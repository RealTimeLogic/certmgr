local config,util,csrReader=app.config,app.util,app.csr
local M={}

local algorithms={
   ["ecc-p256"]={family="ecc",key={key="ecc",curve="SECP256R1"},hash="sha256",label="Elliptic curve P-256"},
   ["ecc-p384"]={family="ecc",key={key="ecc",curve="SECP384R1"},hash="sha384",label="Elliptic curve P-384"},
   ["rsa-2048"]={family="rsa",key={key="rsa",bits=2048},hash="sha256",label="RSA, 2048-bit"},
   ["rsa-3072"]={family="rsa",key={key="rsa",bits=3072},hash="sha384",label="RSA, 3072-bit"}
}

M.algorithms=algorithms
M.algorithmOrder={"ecc-p256","ecc-p384","rsa-2048","rsa-3072"}

local rootPolicy={profile="rootCA",pathLen=0}

local function ipv4Bytes(value)
   local a,b,c,d=value:match("^IP:(%d+)%.(%d+)%.(%d+)%.(%d+)$")
   a,b,c,d=tonumber(a),tonumber(b),tonumber(c),tonumber(d)
   if not a or not b or not c or not d or a > 255 or b > 255 or c > 255 or d > 255 then
      return nil
   end
   return string.char(a,b,c,d)
end

local function tlsServerPolicy(sans)
   local approved={}
   for _,san in ipairs(sans or {}) do
      if type(san) ~= "string" then return nil,"invalid approved server identity" end
      local nameType,value
      if san:sub(1,3) == "IP:" then
         nameType,value="IP",ipv4Bytes(san)
      else
         nameType,value="DNS",san
      end
      if not value then return nil,"invalid approved server identity" end
      approved[nameType.."\0"..value]=true
   end
   local expectedCount=#(sans or {})
   return {
      profile="tlsServer",
      approveSANs=function(names)
         if type(names) ~= "table" or #names ~= expectedCount then return false end
         local seen={}
         for _,name in ipairs(names) do
            if type(name) ~= "table" or
               (name.type ~= "DNS" and name.type ~= "IP") or
               type(name.value) ~= "string" then
               return false
            end
            local key=name.type.."\0"..name.value
            if not approved[key] or seen[key] then return false end
            seen[key]=true
         end
         return true
      end
   }
end

local function call(label,func,...)
   local ok,a=pcall(func,...)
   if not ok or not a then return nil,"Mako Server could not complete "..label.."." end
   return a
end

local function fingerprint(der)
   return util.hex(ba.crypto.hash("sha256")(der)(true)):upper()
end

local function inspect(certPem)
   local der,err=util.pemToDer(certPem)
   if not der then return nil,err end
   local parsed,parseErr=call("certificate inspection",ba.parsecert,der)
   if not parsed then return nil,parseErr end
   -- Typed IP addresses contain binary octets. Convert before JSON encoding.
   for _,entry in ipairs(parsed.sanNames or {}) do
      if entry.type == "IP" and #entry.value == 4 then
         entry.value=string.format("%d.%d.%d.%d",entry.value:byte(1,4))
      end
   end
   return der,parsed,fingerprint(der)
end

-- The one-root index is 16 bytes (4-byte header, 8-byte name, 4-byte
-- offset). Older 64-bit Mako builds stored the root at offset 20.
-- Upgrading Mako leaves those SQLite rows intact. Check the root in
-- both layouts and omit any gap on export without rewriting the row.
function M.publicCAList(list,der)
   if type(list) ~= "string" or #list < 16 or list:sub(1,4) ~= "\0\0\0\1" or
      type(der) ~= "string" or #der == 0 then return nil end
   local offset=string.unpack(">I4",list,13)
   if offset < 16 or offset+#der ~= #list or list:sub(offset+1) ~= der then return nil end
   if offset == 16 then return list end
   return list:sub(1,12)..string.pack(">I4",16)..der
end

local function rootRecord(certificate,csr,algorithm)
   local der,parsed,fp=inspect(certificate)
   if not der then return nil,parsed end
   local store,err=call("SharkSSL trust-list creation",ba.create.certstore)
   if not store then return nil,err end
   if not store:addcert(certificate) then return nil,"Cannot add the root to the trust list." end
   local list=M.publicCAList(store:data(),der)
   if not list then return nil,"Cannot prepare the trust list." end
   return {csr=csr,certificate=certificate,der=der,parsed=parsed,fingerprint=fp,
      shark_ca_list=list,hash=algorithm.hash}
end

-- Keep C identifiers independent of user-supplied labels and subject names.
local function header(id,name,description,data)
   local guard=name:upper().."_"..id:upper().."_H"
   local lines={
      "/* "..description.." */",
      "#ifndef "..guard,
      "#define "..guard,
      "",
      "static const unsigned char "..name.."[] = {"
   }
   local row={}
   for pos=1,#data,12 do
      local n=math.min(12,#data-pos+1)
      for i=1,n do row[i]=string.format("0x%02X",data:byte(pos+i-1)) end
      lines[#lines+1]="   "..table.concat(row,", ",1,n)..","
   end
   lines[#lines+1]="};\n\n#endif\n"
   return table.concat(lines,"\n")
end

function M.caHeader(id,list)
   return header(id,"certmgr_ca_list","Public SharkSSL trust list for SharkSsl_setCAListEx.",list)
end

-- The binary download and the C array use the same native identity.
-- Only call this on the PKI worker for an explicit server-key export.
function M.serverIdentity(certificate,key)
   local identity,err=call("SharkSSL server identity creation",ba.create.sharkcert,certificate.cert_pem,key)
   if not identity then return nil,err end
   if type(identity.data) ~= "function" then
      return nil,"This Mako Server build cannot export SharkSSL server identities."
   end
   local data
   data,err=call("SharkSSL server identity export",identity.data,identity)
   if not data then return nil,err end
   if type(data) ~= "string" or #data <= #certificate.cert_der or
      data:sub(1,#certificate.cert_der) ~= certificate.cert_der then
      return nil,"The SharkSSL server identity does not match the certificate."
   end
   return data
end

function M.serverHeader(certificate,key)
   local data,err=M.serverIdentity(certificate,key)
   if not data then return nil,err end
   return header(certificate.id,"certmgr_server_cert",
      "SharkSSL server identity for SharkSsl_addCertificateEx. Contains an unencrypted private key. Keep secret.",data)
end

function M.tpmAuthoritySupported()
   return type(ba.tpm) == "table" and type(ba.tpm.createcertificate) == "function"
end

function M.tpmAuthorityEnabled()
   return config.keyMode == "unique" and M.tpmAuthoritySupported()
end

local function tpmKeyName(id)
   return "certmgr.authority."..id..".v1"
end

local function ensureTpmKey(authority,algorithm)
   local expected=tpmKeyName(authority.id)
   if authority.tpm_key_name ~= expected then
      return nil,"invalid TPM authority-key reference"
   end
   if not ba.tpm.haskey(expected) then
      local ok,err=call("TPM authority-key recreation",ba.tpm.createkey,expected,algorithm.key)
      if not ok then return nil,err end
   end
   return expected
end

function M.createAuthority(input)
   local algorithm=algorithms[input.algorithm]
   if not algorithm then return nil,"unsupported authority algorithm" end
   if algorithm.family == "ecc" and M.tpmAuthorityEnabled() then
      local keyName=tpmKeyName(input.id)
      local ok,err=call("TPM authority-key generation",ba.tpm.createkey,keyName,algorithm.key)
      if not ok then return nil,err end
      local csr
      csr,err=call("authority certificate-request generation",ba.tpm.createcsr,keyName,input.dn,
         "",{"SSL_CA"},{"KEY_CERT_SIGN","CRL_SIGN"},algorithm.hash)
      if not csr then return nil,err end
      local certificate
      certificate,err=call("authority certificate generation",ba.tpm.createcertificate,keyName,
         csr,util.utcDate(input.not_before),util.utcDate(input.not_after),1,algorithm.hash,rootPolicy)
      if not certificate then return nil,err end
      local combined
      combined,err=call("TPM authority certificate validation",ba.tpm.sharkcert,keyName,certificate)
      if not combined then return nil,err end
      local record
      record,err=rootRecord(certificate,csr,algorithm)
      if not record then return nil,err end
      record.key_provider,record.tpm_key_name="tpm",keyName
      return record
   end
   local key,err=call("authority key generation",ba.create.key,algorithm.key)
   if not key then return nil,err end
   local csr
   csr,err=call("authority certificate-request generation",ba.create.csr,key,input.dn,
      "",{"SSL_CA"},{"KEY_CERT_SIGN","CRL_SIGN"},algorithm.hash)
   if not csr then return nil,err end
   local certificate
   certificate,err=call("authority certificate generation",ba.create.certificate,
      csr,key,util.utcDate(input.not_before),util.utcDate(input.not_after),1,algorithm.hash,rootPolicy)
   if not certificate then return nil,err end
   local record
   record,err=rootRecord(certificate,csr,algorithm)
   if not record then return nil,err end
   record.key_provider,record.key="encrypted",key
   return record
end

local function signRequest(input,authority,keyvault,csr,policy)
   local algorithm=algorithms[authority.algorithm]
   if not algorithm then return nil,"authority uses an unsupported algorithm" end
   local caKey,caKeyName,err
   if authority.key_provider == "tpm" then
      if algorithm.family ~= "ecc" then
         return nil,"TPM authority uses an unsupported key algorithm"
      end
      if not M.tpmAuthoritySupported() then
         return nil,"TPM authority signing is unavailable in this Mako Server build"
      end
      caKeyName,err=ensureTpmKey(authority,algorithm)
      if not caKeyName then return nil,err end
   elseif authority.key_provider == "encrypted" then
      caKey,err=keyvault.decrypt(authority,"authority",authority.id,authority.algorithm)
      if not caKey then return nil,err end
   else
      return nil,"authority uses an unsupported private-key provider"
   end
   local certificate
   if caKeyName then
      certificate,err=call("server-certificate signing",ba.tpm.createcertificate,caKeyName,csr,
         authority.cert_pem,util.utcDate(input.not_before),util.utcDate(input.not_after),
         input.serial,algorithm.hash,policy)
   else
      certificate,err=call("server-certificate signing",ba.create.certificate,csr,
         authority.cert_pem,caKey,util.utcDate(input.not_before),util.utcDate(input.not_after),
         input.serial,algorithm.hash,policy)
   end
   caKey=nil
   return certificate,err
end

local function serverNames(names)
   local result={}
   for i,name in ipairs(names) do
      if name.type=="DNS" and util.hostIsDns(name.value) then
         result[i]=name.value
      elseif name.type=="IP" and #name.value==4 then
         result[i]=string.format("IP:%d.%d.%d.%d",name.value:byte(1,4))
      else
         return nil
      end
   end
   if #result>0 and #result<=16 then return result end
end

function M.reviewRequest(text,input,authority,keyvault)
   local request,der=csrReader.read(text)
   if not request then return nil,der end
   local issuer=algorithms[authority.algorithm]
   if not issuer or issuer.family~=algorithms[request.algorithm].family then
      local family=algorithms[request.algorithm].family=="ecc" and "an elliptic-curve" or "an RSA"
      return nil,"The request uses "..algorithms[request.algorithm].label..". Choose "..family.." authority."
   end
   -- The API requires a positive serial even for a rejected request. Returning
   -- false stops the signer before issuance, so no serial is allocated here.
   local names
   local preview={serial=1,not_before=input.not_before,not_after=input.not_after}
   local cert=signRequest(preview,authority,keyvault,request.pem,{
      profile="tlsServer",
      approveSANs=function(entries)
         names=entries
         return false
      end
   })
   if cert or not names then
      return nil,"Cannot verify the request. Check its signature, server names and requested extensions."
   end
   input.san_list=serverNames(names)
   if not input.san_list then return nil,"Use only DNS host names and IPv4 addresses in this request." end
   input.pem=request.pem
   input.dn=request.dn
   input.algorithm=request.algorithm
   input.fingerprint=fingerprint(der)
   input.issuer_fingerprint=authority.fingerprint_sha256
   return input
end

function M.signReviewedRequest(input,authority,keyvault)
   if authority.id~=input.authority_id or authority.fingerprint_sha256~=input.issuer_fingerprint or
      not algorithms[authority.algorithm] or algorithms[authority.algorithm].family~=algorithms[input.algorithm].family or
      fingerprint(authority.cert_der)~=input.issuer_fingerprint or
      util.pemToDer(authority.cert_pem)~=authority.cert_der or
      input.not_after>=tonumber(authority.not_after) or input.not_before<tonumber(authority.not_before) then
      return nil,"The authority has changed. Review the request again."
   end
   local policy,err=tlsServerPolicy(input.san_list)
   if not policy then return nil,err end
   local cert
   cert,err=signRequest(input,authority,keyvault,input.pem,policy)
   if not cert then return nil,err end
   local der,parsed,fp=inspect(cert)
   if not der then return nil,parsed end
   return {certificate=cert,fingerprint=fp}
end

function M.createTlsServer(input,authority,keyvault)
   local algorithm=algorithms[authority.algorithm]
   if not algorithm then return nil,"authority uses an unsupported algorithm" end
   local policy,err=tlsServerPolicy(input.san_list)
   if not policy then return nil,err end
   local leafKey
   leafKey,err=call("server-key generation",ba.create.key,algorithm.key)
   if not leafKey then return nil,err end
   local csr
   csr,err=call("server certificate-request generation",ba.create.csr,leafKey,input.dn,input.san,
      {"SSL_SERVER"},{"DIGITAL_SIGNATURE"},algorithm.hash)
   if not csr then return nil,err end
   local certificate
   certificate,err=signRequest(input,authority,keyvault,csr,policy)
   if not certificate then return nil,err end
   local der,parsed,fp=inspect(certificate)
   if not der then leafKey=nil return nil,parsed end
   local shark,sharkErr=call("SharkSSL certificate validation",ba.create.sharkcert,certificate,leafKey)
   if not shark then leafKey=nil return nil,sharkErr end
   return {
      key=leafKey,
      csr=csr,
      certificate=certificate,
      der=der,
      parsed=parsed,
      fingerprint=fp,
      hash=algorithm.hash
   }
end

return M

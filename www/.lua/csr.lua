-- Read only the PKCS #10 subject and public key missing from approveSANs.
-- SharkSSL verifies the request signature, extensions and typed server names.
local util=app.util
local M={maxBytes=8192}

-- Each reader is confined to one DER value. No recursive traversal.
local function reader(data)
   local pos=1
   return function(tag)
      if not tag then return pos>#data end
      local actual,size=data:byte(pos,pos+1)
      assert(size and (actual==tag or type(tag)=="table" and tag[actual]))
      pos=pos+2
      if size>=128 then
         assert(size==129 or size==130)
         local width=size-128
         size,pos=string.unpack(">I"..width,data,pos)
         assert(size >= (width==1 and 128 or 256))
      end
      assert(pos+size-1<=#data)
      pos=pos+size
      return data:sub(pos-size,pos-1)
   end
end

local attributes={
   ["550403"]="commonname", ["550406"]="countryname", ["550407"]="locality",
   ["550408"]="province", ["55040a"]="organization", ["55040b"]="unit",
   ["2a864886f70d010901"]="email"
}

local function subject(data)
   local nextSet=reader(data)
   local dn={}
   while not nextSet() do
      local set=reader(nextSet(0x31))
      local attr=reader(set(0x30))
      local field=attributes[util.hex(attr(6))]
      local value=attr({[12]=true,[19]=true,[22]=true})
      if not field or dn[field] or not set() or not attr() or #value>128 or
         value~=util.trim(value) then
         return nil,"Use standard, single-valued subject fields of at most 128 characters."
      end
      -- The signer re-encodes directory names as ASN.1 PrintableString,
      -- even when the incoming request uses UTF8String. Email uses IA5String.
      if field=="email" then
         if not value:match("^[!-~]+@[!-~]+$") then return nil,"Invalid email in the request." end
      elseif not value:match("^[a-zA-Z0-9 '()+,./:=?%-]+$") then
         return nil,"Unsupported character in the request’s "..field.." field. Use plain letters, numbers, spaces or simple punctuation."
      elseif field=="countryname" and not value:match("^[a-zA-Z][a-zA-Z]$") then
         return nil,"Use a two-letter country code in the request."
      end
      dn[field]=value
   end
   -- The TLS server profile issues a noncritical SAN extension, which
   -- requires a nonempty subject (RFC 5280, section 4.2.1.6).
   if not next(dn) then return nil,"Include a subject in the request, such as the server’s common name." end
   return dn
end

local curves={
   ["2a8648ce3d030107"]={name="ecc-p256",bytes=65},
   ["2b81040022"]={name="ecc-p384",bytes=97}
}

local function publicKey(data)
   local spki=reader(data)
   local alg=reader(spki(0x30))
   local oid=util.hex(alg(6))
   local bits=spki(3)
   assert(spki() and bits:byte(1)==0)
   if oid=="2a8648ce3d0201" then
      local curve=curves[util.hex(alg(6))]
      if curve and alg() and bits:byte(2)==4 and #bits==curve.bytes+1 then return curve.name end
   elseif oid=="2a864886f70d010101" then
      if not alg() then assert(alg(5)=="" and alg()) end
      local body=reader(bits:sub(2))
      local key=reader(body(0x30))
      local modulus,exponent=key(2),key(2)
      assert(body() and key() and #exponent>0)
      if modulus:byte(1)==0 and #modulus>1 and modulus:byte(2)>=128 then
         if #modulus==257 then return "rsa-2048" end
         if #modulus==385 then return "rsa-3072" end
      end
   end
end

local function parse(der)
   local outer=reader(der)
   local request=reader(outer(0x30))
   local info=reader(request(0x30))
   assert(outer() and info(2)=="\0")
   local dn,err=subject(info(0x30))
   if not dn then return nil,err end
   local algorithm=publicKey(info(0x30))
   if not algorithm then return nil,"Use a P-256, P-384, RSA-2048 or RSA-3072 public key." end
   -- Accept only an extension request. Do not retain a challenge password.
   local attrs=reader(info(0xa0))
   if attrs() then return nil,"Include a server name or IPv4 address in the request’s Subject Alternative Names." end
   local extensions=reader(attrs(0x30))
   if not attrs() or util.hex(extensions(6))~="2a864886f70d01090e" then
      return nil,"Only the extension request attribute is supported. Omit challenge passwords."
   end
   extensions(0x31)
   request(0x30)
   local signature=request(3)
   assert(info() and extensions() and request() and #signature>1 and signature:byte(1)==0)
   return {dn=dn,algorithm=algorithm}
end

function M.read(text)
   if type(text)~="string" or #text>M.maxBytes then return nil,"Choose a PEM request up to 8 KB." end
   local label,body=util.trim(text):match("^%-%-%-%-%-BEGIN ([A-Z ]+)%-%-%-%-%-[ \t]*[\r\n]([A-Za-z0-9+/=%s]+)[\r\n]%-%-%-%-%-END %1%-%-%-%-%-$")
   if label~="CERTIFICATE REQUEST" and label~="NEW CERTIFICATE REQUEST" then
      return nil,"Provide one PEM certificate signing request. Never submit a private key."
   end
   body=body:gsub("%s","")
   local ok,der=pcall(ba.b64decode,body)
   if ok and der and ba.b64encode(der)==body then
      local valid,record,err=pcall(parse,der)
      if valid then
         if not record then return nil,err end
         record.pem="-----BEGIN CERTIFICATE REQUEST-----\n"..body.."\n-----END CERTIFICATE REQUEST-----\n"
         return record,der
      end
   end
   return nil,"Invalid certificate signing request. Check the PEM text and try again."
end

return M

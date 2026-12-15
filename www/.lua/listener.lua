local config,keyvault,hybrid=app.config,app.keyvault,app.hybrid
local M={}
local active
local closing=false

local function closeActive()
   if not active then return end
   local connection=active.connection
   active=nil
   if connection then
      local ok,err=pcall(connection.close,connection)
      if not ok then trace("certmgr TLS test listener close failed",err) end
   end
   collectgarbage()
end

function M.start(certificate)
   if closing then return nil,"Certificate Manager is shutting down." end
   if certificate.status ~= "active" then return nil,"Select an issued certificate." end
   local now=os.time()
   if now < tonumber(certificate.not_before) or now >= tonumber(certificate.not_after) then
      return nil,"This certificate is outside its validity period."
   end
   local key,err=keyvault.decrypt(certificate,"certificate",certificate.id,certificate.algorithm)
   if not key then return nil,err end
   local ok,sharkCert=pcall(ba.create.sharkcert,certificate.cert_pem,key)
   key=nil
   if not ok or not sharkCert then return nil,"Cannot load this certificate and private key." end
   local shark=ba.create.sharkssl(nil,{server=true})
   if not shark or not shark:addcert(sharkCert) then return nil,"Cannot install this certificate." end
   if closing then return nil,"Certificate Manager is shutting down." end
   closeActive()
   local ipv6=config.testAddress:find(":",1,true) ~= nil
   for port=config.testPort,config.testPort+config.testPortCount-1 do
      local connection=ba.create.servcon(port,{shark=shark,intf=config.testAddress,ipv6=ipv6})
      if connection then
         local test={
            connection=connection,
            shark=shark,
            sharkCert=sharkCert,
            port=port,
            address=config.testAddress,
            ipv6=ipv6,
            certificate_id=certificate.id,
            common_name=certificate.common_name,
            started_at=os.time()
         }
         active=test
         test.hybrid,test.checkError=hybrid.check(test,certificate.shark_ca_list)
         if active ~= test then return nil,"The test stopped before the check finished." end
         return M.status()
      end
   end
   return nil,"No test port is available. Check the address and port range in mako.conf."
end

function M.stop()
   closeActive()
   return true
end

function M.status()
   if not active then return {running=false} end
   return {
      running=true,
      port=active.port,
      address=active.address,
      certificate_id=active.certificate_id,
      common_name=active.common_name,
      hybrid=active.hybrid,
      checkError=active.checkError,
      started_at=active.started_at
   }
end

function M.close()
   closing=true
   hybrid.cancel()
   closeActive()
end

return M

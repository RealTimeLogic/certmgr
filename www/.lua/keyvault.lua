local config=app.config
local M={}

local function masterKey(mode)
   if not ba.tpm then return nil,"Mako Server's private-key protection service is unavailable" end
   local derive
   if mode == "global" then derive=ba.tpm.globalkey
   elseif mode == "unique" then derive=ba.tpm.uniquekey end
   if type(derive) ~= "function" then return nil,"The configured private-key protection mode is unavailable" end
   local ok,raw=pcall(derive,config.keyName,32)
   if not ok or type(raw) ~= "string" or #raw == 0 then return nil,"Private-key protection failed." end
   local hash=ba.crypto.hash"sha256"
   return hash(raw)(true)
end

local function aad(kind,id,algorithm)
   -- Version 1 used contiguous fields. Keep existing records readable.
   return table.concat{"certmgr-key-v1",kind,id,algorithm}
end

function M.encrypt(plaintext,kind,id,algorithm,mode)
   mode=mode or config.keyMode
   if type(plaintext) ~= "string" or #plaintext == 0 then return nil,"private key is empty" end
   if #plaintext > 0xFFF0 then return nil,"The private key is too large to encrypt" end
   local key,err=masterKey(mode)
   if not key then return nil,err end
   local iv=ba.rndbs(12)
   if type(iv) ~= "string" or #iv ~= 12 then return nil,"Cannot generate a private-key nonce." end
   local cipher=ba.crypto.symmetric("GCM",key,iv)
   if not cipher then return nil,"Private-key encryption is unavailable." end
   cipher:setauth(aad(kind,id,algorithm))
   local ciphertext,tag=cipher:encrypt(plaintext)
   key=nil
   if not ciphertext or #ciphertext ~= #plaintext or not tag or #tag ~= 16 then
      return nil,"Private-key encryption failed."
   end
   return {
      ciphertext=ciphertext,
      iv=iv,
      tag=tag,
      mode=mode,
      version=1
   }
end

function M.decrypt(record,kind,id,algorithm)
   if tonumber(record.key_version) ~= 1 then return nil,"unsupported private-key record version" end
   if type(record.key_iv) ~= "string" or #record.key_iv ~= 12 or
      type(record.key_tag) ~= "string" or #record.key_tag ~= 16 or
      type(record.key_ciphertext) ~= "string" or #record.key_ciphertext == 0 or
      #record.key_ciphertext > 0xFFF0 then return nil,"Invalid encrypted private-key record." end
   local mode=record.key_mode
   if mode ~= "unique" and mode ~= "global" then return nil,"invalid private-key protection mode" end
   local key,err=masterKey(mode)
   if not key then return nil,err end
   local cipher=ba.crypto.symmetric("GCM",key,record.key_iv)
   if not cipher then return nil,"Private-key decryption is unavailable." end
   cipher:setauth(aad(kind,id,algorithm))
   local ok,plaintext=pcall(cipher.decrypt,cipher,record.key_ciphertext,record.key_tag)
   key=nil
   if not ok or not plaintext then
      return nil,"private key authentication/decryption failed"
   end
   return plaintext
end

return M

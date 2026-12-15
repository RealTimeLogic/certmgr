-- A fresh Mako client checks the running test listener. Because :cipher()
-- omits the group, observe just our own server's public hello.
-- SharkSSL still owns the complete handshake, cryptography and trust check.
local M={}
local checking
local groups={
   -- TLS named group, name and server share length (RFC 10024 section 4.2).
   [4587]={"SecP256r1MLKEM768",1153},
   [4588]={"X25519MLKEM768",1120},
   [4589]={"SecP384r1MLKEM1024",1665}
}

-- RFC 8446 sections 4.1.3 and 4.2.8. A two-byte key_share in a retry
-- request is only a proposal. Require the full share in the final hello.
local function serverGroup(hello)
   if #hello < 44 or hello:byte(1) ~= 2 then return end
   local sessionLen=hello:byte(39)
   local pos=43+sessionLen
   if sessionLen > 32 or pos+1 > #hello then return end
   local length
   length,pos=string.unpack(">I2",hello,pos)
   if pos+length ~= #hello+1 then return end
   while pos+3 <= #hello do
      local kind,size,first=string.unpack(">I2I2",hello,pos)
      pos=first+size
      if pos > #hello+1 then return end
      if kind == 51 and size >= 4 then
         local id,bytes=string.unpack(">I2I2",hello,first)
         local group=groups[id]
         if group and bytes == group[2] and size == bytes+4 then return group[1] end
      end
   end
end

local function negotiatedGroup(data)
   local pos,hello=1,""
   while pos+4 <= #data do
      local kind,length,first=string.unpack(">BxxI2",data,pos)
      pos=first+length
      if pos > #data+1 then return end
      if kind == 22 then
         hello=hello..data:sub(first,pos-1)
         if #hello >= 4 then
            local n=4+string.unpack(">I3",hello,2)
            if #hello >= n then
               local group=serverGroup(hello:sub(1,n))
               if group then return group end
               hello=hello:sub(n+1)
            end
         end
      elseif kind ~= 20 then return end
   end
end

local function forward(source,destination,observation)
   while true do
      local bytes=source:read(2000)
      if not bytes then break end
      if observation and #observation.prefix < 4096 then
         observation.prefix=observation.prefix..bytes:sub(1,4096-#observation.prefix)
      end
      if not destination:write(bytes) then break end
   end
   destination:close()
end

local function closePair(pair)
   pair.closed=true
   if pair.acceptor then pair.acceptor:close() end
   if pair.peer then pair.peer:close() end
   if pair.server then pair.server:close() end
end

function M.cancel()
   -- Closing the other end wakes the PKI worker. It owns the TLS client.
   if checking then closePair(checking) end
end

local function run(pair,listener,caList)
   if type(caList) ~= "string" or #caList == 0 then return nil,"The issuing root is unavailable." end
   local shark=ba.create.sharkssl(caList,{cachesize=0})
   if not shark then return nil,"Cannot create a secure client." end

   -- Connect both ends before accepting. Only the matching loopback source
   -- port may participate. No request or certificate text selects a destination.
   local loop="127.0.0.1"
   local unavailable="Cannot open a local connection for the hybrid check."
   pair.acceptor=ba.socket.bind(0,{intf=loop})
   if not pair.acceptor then return nil,unavailable end
   local _,port=pair.acceptor:sockname()
   if not port or port == 0 then return nil,unavailable end
   pair.client=ba.socket.connect(loop,port,{timeout=1000})
   if not pair.client or pair.closed then return nil,unavailable end
   local _,expected=pair.client:sockname()
   pair.server=ba.socket.connect(listener.address,listener.port,{timeout=1000,ipv6=listener.ipv6})
   if not pair.server or pair.closed then return nil,unavailable end
   local waiting=pair.acceptor:event(function(s)
      local peer=s:accept()
      if not peer then return end
      local address,source=peer:peername()
      if address ~= loop or not expected or source ~= expected then peer:close() return end
      pair.peer=peer
      if not peer:event(forward,"s",pair.server) or
         not pair.server:event(forward,"s",peer,pair) then peer:close() end
      -- Returning ends the one-shot accept coroutine and closes its socket.
   end)
   if not waiting then return nil,unavailable end
   local client=pair.client
   if not client:upgrade(shark) then return nil,"The local TLS handshake failed." end
   if not client:trusted(listener.common_name) then
      return nil,"Mako Server could not verify the issuing root, validity or primary server name."
   end
   local cipher,protocol=client:cipher()
   if protocol ~= "TLS_1_3" then return nil,"This connection did not use TLS 1.3." end
   local group=negotiatedGroup(pair.prefix)
   if not group then return nil,"The connection did not confirm a supported hybrid group." end
   -- Confirm that the server accepted the client's Finished message too.
   local head="HEAD "..app.base.."static/styles.css HTTP/1.0\r\nHost: localhost\r\n\r\n"
   local reply=""
   if client:write(head) then
      while #reply < 13 do
         local data=client:read(1500)
         if not data or #data == 0 then break end
         reply=reply..data
      end
   end
   if not reply:match("^HTTP/1%.[01] 200 ") then
      return nil,"The test server did not confirm the secure request."
   end
   return {group=group,cipher=cipher}
end

function M.check(listener,caList)
   local pair={prefix=""}
   local timer=ba.timer(function() closePair(pair) end)
   checking=pair
   timer:set(4000)
   local ok,result,err=pcall(run,pair,listener,caList)
   timer:cancel()
   checking=nil
   if pair.client then pair.client:close() end
   closePair(pair)
   if not ok then return nil,"The local hybrid check is unavailable on this Mako Server." end
   return result,err
end

return M

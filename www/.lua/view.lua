local app=app
local M={}

function M.algorithm(value)
   local item=app.pki.algorithms[value]
   return item and item.label or tostring(value or "Unknown")
end

function M.date(value)
   if not value or not tonumber(value) then return "Unavailable" end
   return app.util.utcText(value)
end

function M.shortFingerprint(value)
   if not value or value == "" then return "Unavailable" end
   local groups={}
   for pos=1,#value,4 do groups[#groups+1]=value:sub(pos,pos+3) end
   return table.concat(groups," ")
end

function M.authorityFromRequest(request,forIssuance)
   local id=app.util.trim(request:data"ca")
   local authorities,err=app.store.listAuthorities()
   if not authorities then return nil,nil,err end
   for _,authority in ipairs(authorities) do
      if id == "" or authority.id == id then
         if not forIssuance or app.validate.maxDays(authority) > 0 then
            return authority,authorities
         end
      end
   end
   if id ~= "" then return nil,authorities,"The requested authority is unavailable." end
   return nil,authorities
end

function M.state(record)
   if record.status == "active" then
      local now=os.time()
      if tonumber(record.not_after) <= now then return "expired" end
      if tonumber(record.not_before) > now then return "future" end
   end
   return record.status
end

function M.status(record)
   local value=M.state(record)
   local class=value == "active" and "status-good" or
      (value == "pending" and "status-warn" or "status-bad")
   local labels={active="Active",pending="In progress",failed="Failed",expired="Expired",future="Not yet valid"}
   return '<span class="status '..class..'">'..app.util.html(labels[value] or value or "Unknown")..'</span>'
end

local dnFields={
   {"commonname","Common name"},{"organization","Organization"},{"unit","Organizational unit"},
   {"locality","Locality"},{"province","State or province"},{"countryname","Country"},{"email","Email"}
}

function M.nativeFields(json)
   local parsed=app.util.safeJsonDecode(json,{})
   local out={}
   local function field(label,value)
      if value and value ~= "" then
         out[#out+1]='<dt>'..label..'</dt><dd>'..app.util.html(value)..'</dd>'
      end
   end
   local function nameFields(prefix,dn)
      for _,item in ipairs(dnFields) do
         field(prefix.." "..item[2]:lower(),dn and dn[item[1]])
      end
   end
   local function dateField(label,raw)
      if not raw then return end
      local seconds=ba.parsecerttime(raw)
      field(label,seconds ~= 0 and M.date(seconds) or raw)
   end
   nameFields("Subject",parsed.subject)
   nameFields("Issuer",parsed.issuer)
   dateField("Valid from",parsed.tzfrom)
   dateField("Valid until",parsed.tzto)
   for _,name in ipairs(parsed.san or {}) do field("Host name",name) end
   for _,name in ipairs(parsed.sanNames or {}) do
      if name.type == "IP" then
         local value=name.value
         if #value == 4 then value=string.format("%d.%d.%d.%d",value:byte(1,4)) end
         if app.util.hostIsIPv4(value) then field("Network address",value) end
      end
   end
   if #out == 0 then return '<p class="muted">No parsed fields are available.</p>' end
   return '<dl class="detail-grid">'..table.concat(out)..'</dl>'
end

function M.dnFields(json)
   local dn=app.util.safeJsonDecode(json,{})
   local out={'<dl class="detail-grid">'}
   for _,item in ipairs(dnFields) do
      local key=item[1]
      if dn[key] and dn[key] ~= "" then
         out[#out+1]='<dt>'..item[2]..'</dt><dd>'..app.util.html(dn[key])..'</dd>'
      end
   end
   out[#out+1]='</dl>'
   return table.concat(out)
end

return M

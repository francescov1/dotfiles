-- Prefix is caps+g: Karabiner maps caps lock to ctrl+alt+shift.
rex.bind("ctrl+alt+shift+g>shift+5", "pane.split", { direction = "right" })
rex.bind("ctrl+alt+shift+g>shift+'", "pane.split", { direction = "down" })
rex.bind("ctrl+alt+shift+g>c", "client.tab.new")
rex.bind("ctrl+alt+shift+g>\\", "pane.balance")
rex.bind("ctrl+alt+shift+g>-", "pane.balance")
rex.bind("ctrl+alt+shift+g>r", "client.config.reload")

rex.bind("ctrl+h", "pane.focus", { direction = "left" })
rex.bind("ctrl+j", "pane.focus", { direction = "down" })
rex.bind("ctrl+k", "pane.focus", { direction = "up" })
rex.bind("ctrl+l", "pane.focus", { direction = "right" })
rex.bind("ctrl+alt+shift+h", "pane.focus", { direction = "left" })
rex.bind("ctrl+alt+shift+j", "pane.focus", { direction = "down" })
rex.bind("ctrl+alt+shift+k", "pane.focus", { direction = "up" })
rex.bind("ctrl+alt+shift+l", "pane.focus", { direction = "right" })

rex.bind("alt+shift+[", "pane.resize", { amount = 5, direction = "left" })
rex.bind("alt+shift+]", "pane.resize", { amount = 5, direction = "right" })
rex.bind("alt+-", "pane.resize", { amount = 5, direction = "down" })
rex.bind("alt+=", "pane.resize", { amount = 5, direction = "up" })
rex.bind("alt+shift+-", "pane.resize", { amount = 5, direction = "down" })
rex.bind("alt+shift+=", "pane.resize", { amount = 5, direction = "up" })

rex.bind("alt+u", "pane.send_key", { key = "alt+u" })

local home = os.getenv("HOME") or os.getenv("USERPROFILE")
local ok, local_cfg = pcall(dofile, home and (home .. "/.config/rex.local.lua") or "")
local default_host = (ok and type(local_cfg) == "table" and local_cfg.default_host) or "your-host-name"

local function local_client_label(ctx)
  if ctx.server == nil and ctx.client_id ~= nil then
    local info = rex.call("client.inspect", { client_id = ctx.client_id })
    if info and info.client and info.client.info then
      return info.client.info.label
    end
  end
  local r = rex.exec({ "/usr/sbin/scutil", "--get", "ComputerName" })
  if r and r.ok then
    return (r.stdout:gsub("%s+$", ""))
  end
  return nil
end

rex.action{
  name  = "new_default_session",
  title = "New Session on " .. default_host,
  run   = function(ctx, args)
    local srv = rex.server(default_host)
    local res, err = srv.call("session.create", {
      initial_windows = {
        {
          layout = rex.layout.block{
            flavor = "com.superlogical.terminal.shell",
          },
        },
      },
    })
    if err ~= nil then error(err, 0) end

    -- rex.client.queue("session.select") scopes lookup to the local server when
    -- triggered from a local session, so perform session.select via the remote host.
    local my_label = local_client_label(ctx)
    local list, lerr = srv.call("client.list")
    if lerr ~= nil then error(lerr, 0) end

    local apps = {}
    local target_client_id
    for _, c in ipairs(list.clients or {}) do
      if c.info and c.info.kind == "app" then
        apps[#apps + 1] = c
        if my_label ~= nil and c.info.label == my_label then
          target_client_id = c.client_id
          break
        end
      end
    end
    if target_client_id == nil and #apps == 1 then
      target_client_id = apps[1].client_id
    end
    if target_client_id == nil then
      error("could not identify this Rex app on " .. default_host, 0)
    end

    local _, perr = srv.call("client.perform", {
      client_id = target_client_id,
      action    = "session.select",
      args      = { session_id = res.session_id },
    })
    if perr ~= nil then error(perr, 0) end
  end,
}

rex.bind("cmd+n", "new_default_session")

-- Agent resume is handled by rex-resume (covers agy, claude, and codex uniformly,
-- preserves interactive flags, and notifies resumed sessions after a reboot/restart).
-- Disable Rex's built-in Claude/Codex trust rules so they never race rex-resume.
rex.set("resume.trust.claude", false)
rex.set("resume.trust.codex", false)

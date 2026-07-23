# Findings

## Project Notes

- Flask app exposes VM state/control, config management, log viewing, and BAT script generation.
- RDP listeners accept raw TCP on `0.0.0.0:<rdp_port>` and can auto-wake a VM before proxying to the guest.
- Container runs with host networking and host libvirt socket mounted, so successful abuse reaches host virtualization control.

## Potential Issues

- `app.py`: legacy `/sleep` endpoint is unauthenticated and directly calls `sleep_vm`.
- `app.py` + generated BAT: sleep task calls plain `http://{host}/sleep?vm=...` with no auth token or integrity check.
- `proxy.py`: listeners are only added, never removed or rebound on config changes; deleted/changed VMs can leave stale open ports.
- `virsh.py`: wake/sleep helpers ignore `virsh_cmd` failures and can report success even when the command failed.

# Live capture setup on macOS (one-time)

Live capture reads packets from `/dev/bpf*`. On macOS those devices are
`root`-only by default:

```console
$ ls -l /dev/bpf0
crw-------  1 root  wheel  ... /dev/bpf0
```

Until that changes, PcapView cannot capture — it will show a dialog explaining
this rather than crashing. File loading works regardless.

> **PcapView never changes system permissions for you.** Everything below is
> for you to run and review. Running the app itself with `sudo` is not
> recommended — it runs a full Qt GUI as root.

## Option A — Wireshark's ChmodBPF (recommended)

Wireshark ships the standard fix. If you have Wireshark installed, run its
bundled installer:

```sh
open "/Applications/Wireshark.app/Contents/Resources/Extras/Install ChmodBPF.pkg"
```

Otherwise download Wireshark from https://www.wireshark.org/download.html and
run that package (you can install ChmodBPF alone, without keeping Wireshark).

It creates an `access_bpf` group, adds you to it, and installs a LaunchDaemon
that fixes the device permissions at every boot.

## Option B — manual equivalent

Same effect, three steps.

**1. Create the group and add yourself:**

```sh
sudo dseditgroup -o create -r "Access BPF devices" access_bpf
sudo dseditgroup -o edit -a "$USER" -t user access_bpf
```

**2. Create the boot-time script** at `/Library/Application Support/ChmodBPF/ChmodBPF`:

```sh
#!/bin/sh
chgrp access_bpf /dev/bpf*
chmod g+rw /dev/bpf*
```

```sh
sudo chmod +x "/Library/Application Support/ChmodBPF/ChmodBPF"
```

**3. Create the LaunchDaemon** at `/Library/LaunchDaemons/local.chmodbpf.plist`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>local.chmodbpf</string>
    <key>ProgramArguments</key>
    <array>
        <string>/Library/Application Support/ChmodBPF/ChmodBPF</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
</dict>
</plist>
```

```sh
sudo chown root:wheel /Library/LaunchDaemons/local.chmodbpf.plist
sudo launchctl load -w /Library/LaunchDaemons/local.chmodbpf.plist
```

## Verify

```console
$ ls -l /dev/bpf0
crw-rw----  1 root  access_bpf  ... /dev/bpf0

$ id -Gn | tr ' ' '\n' | grep access_bpf
access_bpf
```

**Log out and back in** if the group doesn't show up in `id -Gn` — group
membership is only picked up on a new login session.

Then start PcapView, pick an interface, and hit **Start Capture**.

## Undoing it

```sh
sudo launchctl unload -w /Library/LaunchDaemons/local.chmodbpf.plist
sudo rm /Library/LaunchDaemons/local.chmodbpf.plist
sudo rm -rf "/Library/Application Support/ChmodBPF"
sudo dseditgroup -o delete access_bpf
```

Permissions on `/dev/bpf*` revert to root-only at the next reboot.

## Troubleshooting

| Symptom | Cause |
|---|---|
| "Capture permission required" dialog | ChmodBPF not installed, or you haven't logged out/in since joining `access_bpf` |
| Capture starts then immediately stops | Interface went down, or another tool grabbed the device — PcapView shows the reason it got from the capture layer |
| "Failed to compile filter expression" | The **capture filter** field uses BPF syntax (`tcp port 443`), not PcapView display-filter syntax (`tcp.port == 443`) |
| No packets on `en0` while on Wi-Fi | Wi-Fi may be on a different interface; `ifconfig` shows which has your IP address (PcapView lists addresses next to interface names) |

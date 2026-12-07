# 03 · File Access Auditing

Course identifier placeholder: `<_your_string_>`.

This Linux lab uses `LD_PRELOAD` to wrap `fopen`, `fwrite`, and `fclose` and record file events, access denials, UTC timestamps, and available SHA-256 hashes. The monitor summarizes denied access by UID and uses distinct write hashes to count observed content changes on a path.

## Run the lab

Use a Linux lab environment with a C compiler, Make, and OpenSSL development headers. Run as a regular user so the denied-access cases exercise file permissions.

```sh
make
make run
```

`test_audit` creates its own sample files and prints monitor commands for the paths it generated. The demo performs three writes with two distinct hashes and attempts six permission-denied opens. The logger writes to `/tmp/access_audit.log` and records `NA` for hashes of files of 4096 bytes or more.

The monitor's `-s` mode reports UIDs denied access to more than five distinct paths. Its `-i` mode reports the users and write activity for one path.

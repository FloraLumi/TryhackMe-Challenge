# TryhackMe-Challenge

# TryHackMe — Jump Write-up

## Privilege Escalation Chain
`Anonymous FTP` → `recon_user` → `dev_user` → `monitor_user` → `ops_user` → `root`

---

## Initial Enumeration & Stage 1: Anonymous FTP → `recon_user`
- **Vulnerability:** Unauthenticated FTP upload directory (`incoming/`) processed automatically by a background job.
- **Proof:**
  ![Nmap and FTP Enumeration](images/01-nmap-ftp-enum.png)
  ![recon_user Reverse Shell](images/02-recon-user-shell.png)
- **Remediation:** Disable anonymous FTP login, isolate upload directories from execution paths, and validate uploaded file types without executing user-supplied files.

---

## Stage 2: `recon_user` → `dev_user`
- **Vulnerability:** `/opt/dev/backup.sh` is writable by `recon_user`'s group and executed by a scheduled task running as `dev_user`.
- **Proof:**
  ![dev_user Privilege Escalation](images/03-dev-user-backup-shell.png)
- **Remediation:** Restrict write permissions on `/opt/dev/backup.sh` (`chmod 750`, owned by `dev_user:dev_user`) and remove `recon_user` from privileged development groups.

---

## Stage 3: `dev_user` → `monitor_user`
- **Vulnerability:** Monitoring automation resolves `ps` from `/opt/dev/bin/ps` (PATH hijacking / writable binary directory).
- **Proof:**
  ![monitor_user Privilege Escalation](images/04-monitor-user-ps-shell.png)
- **Remediation:** Use absolute paths (`/usr/bin/ps`) in scheduled/monitoring scripts and enforce a hardened `PATH` variable.

---

## Stage 4: `monitor_user` → `ops_user`
- **Vulnerability:** `sudo -l` permits `NOPASSWD` execution of `/usr/local/bin/deploy.sh` as `ops_user`, which invokes `./deploy_helper.sh` via a relative path in a writable directory (`/opt/app`).
- **Proof:**
  ![ops_user Privilege Escalation](images/05-ops-user-sudo-deploy.png)
- **Remediation:** Call helper scripts using full absolute paths, lock down ownership/permissions on `/opt/app`, and avoid `NOPASSWD` sudo rules on scripts calling external helpers.

---

## Stage 5: `ops_user` → `root`
- **Vulnerability:** `sudo -l` grants `NOPASSWD` access to `/usr/bin/less`, allowing interactive shell escape via `!/bin/bash`.
- **Proof:**
  ![root Privilege Escalation](images/06-root-less-escape.png)
- **Remediation:** Remove `sudo` access to interactive pagers (`less`) or enforce `NOEXEC` in `/etc/sudoers` where file viewing is strictly required.

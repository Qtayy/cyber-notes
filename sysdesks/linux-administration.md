# Linux Administration Notes

## Package Query & Installation (`dpkg-query` & `apt`)

**Scenario:** Verify whether `remmina` is installed on an Ubuntu system, install it, and confirm the installed version.

**Solution:**
```bash
dpkg-query -W remmina
sudo apt install remmina
dpkg-query -W remmina
```

**Takeaway:**
- `apt` handles remote repositories, downloads, and dependency resolution.
- `dpkg-query` queries the local package database (`/var/lib/dpkg/status`) offline; `-W` (`--show`) outputs the package name and version on a single line.

---



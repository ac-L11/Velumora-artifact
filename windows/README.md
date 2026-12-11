# Collect Windows files in your virtual machine (VM)

The emulator reads the Windows files listed in `windows_files.csv` (63,459
files), registry data, and folder listings. Microsoft files are not distributed.

Reference VM: Windows 11 Education, version 24H2 (OS build 26100.9457), x64,
system locale and UI ko-KR, ANSI code page 949, Korea Standard Time, VMware.
The emulator is configured for ko-KR and code page 949.
Installed updates (Get-HotFix IDs): KB5043113, KB5050575, KB5054273,
KB5124007, KB5126052, KB5128942, KB5129195.

Installation ISO: _(to be completed)_
Update order: _(to be completed)_
KB providing build 26100.9457: _(to be completed)_
Collection time in the VM: _(to be completed)_

1. Copy this `windows/` folder to your own Windows VM.
2. Open **64-bit Windows PowerShell 5.1 as Administrator**, as your usual user.
3. Change into the copied folder and run:

   ```powershell
   Set-ExecutionPolicy -Scope Process Bypass
   .\collect_windows.ps1 -Dest C:\ref
   ```

4. Copy the whole `C:\ref` output folder to `incoming/vm/` on the Linux host.
5. From the artifact root, run `./prepare_windows.sh incoming/vm`.

Allow 10.13 GB for listed file bytes (10,134,925,287 bytes),
plus 3 GB for registry collection and 1 GB of Windows archive margin.
The host also needs space for the archives and extracted files.
Build/locale/code-page differences are warnings. Missing Windows files are
omitted from the tar; size differences are included and reported.
Preparation builds registry.snap and directories.snap from the collected registry
and folder tree; these snapshot files can have different hashes on your VM.
The host script returns 0 (OK), 1 (prepared with differences), or 2 (failure).
Existing extracted folders are kept; remove them yourself to extract again.

Privacy: `collect_ref_reg_users.ps1` collects the running user's registry and
folder names (no file contents in its disk listing). The Windows tar contains
only paths in `windows/windows_files.csv`. Keep the VM output private. During snapshot
building, `prepare_windows.sh` replaces user/computer names, SID, and MachineGuid with
`guest_identity.txt` values. Read the registry collector's help for exclusions.

| File | Purpose |
| --- | --- |
| `collect_windows.ps1` | Entry point: registry first, then Windows file tar |
| `collect_ref_reg_users.ps1` | Registry and folder-name collector |
| `windows_files.csv` | File list: paths, sizes, SHA-256; `used` = 1 for files in folders the emulator reads; `class` = `pe` (MZ and PE signatures), `nls` (other .nls files), or `other` |
| `guest_identity.txt` | Emulated user name, computer name, MachineGuid, and user SID written into the snapshot files |
| `README.md` | VM collection instructions |

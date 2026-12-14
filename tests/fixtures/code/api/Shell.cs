Process.Start("cmd.exe", "/c dir " + folder);
var psi = new ProcessStartInfo("bash", $"-c \"ls {folder}\"");
Process.Start("powershell", "-Command Get-Item " + path);
Process.Start("notepad.exe", file);
Process.Start("cmd.exe", "/c dir");
var fixedPsi = new ProcessStartInfo("git", "status");

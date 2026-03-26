$files = Get-ChildItem `
C:\Users `
-Recurse `
-Filter *.exe `
-ErrorAction SilentlyContinue |
Select -First 5

foreach ($file in $files) {

$hash = Get-FileHash $file.FullName `
-Algorithm SHA256

# send hash to virustotal
}
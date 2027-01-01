#requires -Version 7.0
# Shared interop for creating and removing a temporary profile.
if (!('WA2LabProfile' -as [type])) {
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class WA2LabProfile {
    [DllImport("userenv.dll", ExactSpelling=true, CharSet=CharSet.Unicode)]
    public static extern int CreateAppContainerProfile(string name,string title,string description,IntPtr caps,uint count,out IntPtr sid);
    [DllImport("userenv.dll", ExactSpelling=true, CharSet=CharSet.Unicode)]
    public static extern int DeleteAppContainerProfile(string name);
    [DllImport("advapi32.dll",ExactSpelling=true)]
    public static extern IntPtr FreeSid(IntPtr sid);
}
'@
}

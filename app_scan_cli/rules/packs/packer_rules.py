"""
Complete packer/obfuscation detection engine.
Rules sourced from APKInfo (https://github.com/zhupite/APKInfo) ShellParser.cs
and expanded with common packer indicators.
"""

# Shell/Protector detection rules: {file/regex_pattern -> packer_name}
# Scanned against all files in lib/ and assets/ directories
SHELL_RULES = {
    # 360 加固
    "libjiagu": "360 加固",
    "libprotectclass": "360 加固",
    "libsecexe": "梆梆加固",
    "libsecmain": "梆梆加固",
    "libsecshell": "梆梆加固",
    "libdexhelper": "梆梆企业版",
    # 网易易盾
    "libnesec": "网易易盾",
    "assets/nedata.db": "网易易盾",
    "libnesdk.so": "网易易盾",
    "shellinfo": "网易易盾手游加固",
    "nethtprotect": "网易易盾手游反外挂",
    "unisec": "网易 UNISDK",
    # 爱加密
    "ijiami": "爱加密",
    "libijm": "爱加密",
    "ijm_lib": "爱加密",
    "libexec": "爱加密",
    # 腾讯系列
    "libshell": "腾讯乐固",
    "libtxres": "腾讯",
    "libtup.so": "腾讯",
    "tosversion": "腾讯",
    "tersafe": "腾讯 MTP",
    "libtosprotection.so": "腾讯御安全",
    # 通付盾
    "libegis": "通付盾",
    "libnsaferonly": "通付盾",
    # 百度
    "libbaiduprotect": "百度加固",
    # 顶象
    "libx3g.so": "顶象加固",
    # 阿里系列
    "libmobisec": "阿里",
    "libaliutils": "阿里",
    "libfakejni.so": "阿里",
    "aliprotect.dat": "阿里聚安全",
    "libsgmain.so": "阿里聚安全",
    "libzuma": "阿里聚安全",
    "libpreverify": "阿里聚安全",
    "libdemolish": "阿里聚安全",
    "libsgsecuritybody": "阿里聚安全",
    # 娜迦
    "libwdog.so": "娜迦加固",
    "libchaosvmp.so": "娜迦加固",
    # 几维
    "libgeiri": "几维加固",
    "libkws": "几维加固",
    "libkdp": "几维加固",
    # 海云安
    "libitsec": "海云安",
    "libapktoolplus_jiagu.so": "海云安",
    # 其他
    "libapssec.so": "盛大加固",
    "librsprotect.so": "瑞星加固",
    "libnqshield": "网秦加固",
    "libuusafe": "UU 安全",
    "libmogosec": "中国移动加固",
    "libcmvmp.so": "中国移动加固",
    "libreincp.so": "珊瑚灵御",
    "libapkprotect": "APKProtect",
    "fairguard": "FairGuard 反外挂",
}

# Class name based shell detection (from Application class in Manifest)
CLASS_SHELL_RULES = {
    "com.secneo.apkwrapper": "梆梆加固",
    "com.secneo.guard.ApplicationWrapper": "梆梆加固",
    "com.SecShell.SecShell.AW": "梆梆加固",
    "com.qihoo.util.StubApplication": "360 加固",
    "com.stub.StubApp": "360 加固",
    "com.payegis.ProxyApplication": "通付盾加固",
    "com.nqshield.NqApplication": "网秦加固",
    "com.tencent.StubShell.TxAppEntry": "腾讯加固",
    "com.ijiami.residconfusion.ConfusionApplication": "爱加密",
    "com.shell.SuperApplication": "爱加密",
    "com.edog.AppWrapper": "娜迦加固",
    "com.chaosvmp.AppWrapper": "娜迦加固",
    "com.ali.mobisecenhance.ld.StubApplication": "阿里加固",
    "com.baidu.protect.StubApplication": "百度加固",
    "com.netease.nis.wrapper.MyApplication": "网易易盾",
    "com.geiri.sgcc.EncApplication": "几维加固",
    "com.kiwivm.security.StubApplication": "几维加固",
}

# Anti-debug / anti-tamper indicators found in DEX strings
ANTI_DEBUG_INDICATORS = [
    "tracerpid", "TracerPid", "/proc/self/status",
    "ptrace", "PTRACE_TRACEME", "PTRACE_ATTACH",
    "/proc/%d/maps", "/proc/self/maps",
    "/proc/self/exe", "/proc/self/cmdline",
    "android.os.Debug.isDebuggerConnected",
    "Debug.waitingForDebugger",
]

ANTI_HOOK_INDICATORS = [
    "frida", "Frida", "frida-server",
    "xposed", "Xposed", "de.robv.android.xposed",
    "substrate", "Substrate", "MSHookFunction",
    "cydia", "CydiaSubstrate",
]

ANTI_TAMPER_INDICATORS = [
    "signature", "sign", "certificate",
    "apk.sign", "packageManager",
    "getPackageManager", "verifySignature",
]

REGEX_RULES = [
    (r"libshell-super.*\.so", "腾讯乐固"),
    (r"libshella-.*\.so", "腾讯乐固"),
    (r"libkws.*\.so", "几维加固"),
    (r"libkdp.*\.so", "几维加固"),
    (r"libuusafe.*\.so", "UU 安全"),
]

import re

def detect_packers(files, manifest, dex_strings, native_libs) -> dict:
    """Detect all packers/protectors in an APK.
    
    Args:
        files: list of dicts with 'name' key (internal APK paths)
        manifest: Manifest data dict
        dex_strings: list of strings extracted from DEX
        native_libs: list of native lib dicts with 'name' key
        
    Returns:
        dict with packer detection results
    """
    # Collect all file paths (lowercase)
    file_paths = set()
    file_names = set()
    for f in files:
        name = f.get("name", "")
        file_paths.add(name.lower())
        file_names.add(name.split("/")[-1].lower() if "/" in name else name.lower())
    
    # Collect all SO names
    so_names = set()
    for lib in native_libs:
        so_names.add(lib.get("name", "").lower())
    
    # Search file names and paths for shell rules
    detected = {}
    
    # Check direct SO name matches
    for so_name in so_names:
        for pattern, packer_name in SHELL_RULES.items():
            if pattern.lower() in so_name:
                if packer_name not in detected:
                    detected[packer_name] = {"source": f"so:{so_name}", "pattern": pattern}
                break
    
    # Check full file paths for assets/ patterns
    for fp in file_paths:
        for pattern, packer_name in SHELL_RULES.items():
            if pattern.lower() in fp:
                if packer_name not in detected:
                    detected[packer_name] = {"source": f"file:{fp}", "pattern": pattern}
                break
    
    # Check regex rules
    for fp in file_paths:
        for pattern, packer_name in REGEX_RULES:
            try:
                if re.search(pattern, fp):
                    if packer_name not in detected:
                        detected[packer_name] = {"source": f"regex:{pattern}", "pattern": pattern}
            except re.error:
                pass
    
    # Check manifest Application class
    basic = manifest.get("basic", {})
    app_class = basic.get("application_class", "")
    if app_class:
        for class_pattern, packer_name in CLASS_SHELL_RULES.items():
            if class_pattern in app_class or class_pattern.replace(".", "/") in app_class:
                if packer_name not in detected:
                    detected[packer_name] = {"source": f"manifest:{app_class}", "pattern": class_pattern}
    
    # Check for Java-level protection classes
    android_strings_lower = [s.lower() for s in dex_strings[:1000]]
    all_strings_text = " ".join(android_strings_lower)
    
    for class_pattern, packer_name in CLASS_SHELL_RULES.items():
        search = class_pattern.lower().replace(".", "/")
        if search in all_strings_text:
            if packer_name not in detected:
                detected[packer_name] = {"source": "dex_string", "pattern": class_pattern}
    
    # Anti-debug / hook detection
    anti_debug_found = []
    for indicator in ANTI_DEBUG_INDICATORS:
        if indicator.lower() in all_strings_text:
            anti_debug_found.append(indicator)
    
    anti_hook_found = []
    for indicator in ANTI_HOOK_INDICATORS:
        if indicator.lower() in all_strings_text:
            anti_hook_found.append(indicator)
    
    # Check SO stripped status
    so_stripped_count = 0
    for lib in native_libs:
        if lib.get("size", 0) < 50000:  # Very small SOs are likely stripped
            so_stripped_count += 1
    
    return {
        "packers": detected,
        "packer_list": list(detected.keys()),
        "anti_debug_indicators": list(set(anti_debug_found)),
        "anti_hook_indicators": list(set(anti_hook_found)),
        "has_anti_debug": len(anti_debug_found) > 0,
        "has_anti_hook": len(anti_hook_found) > 0,
        "so_stripped_count": so_stripped_count,
        "covered_packers": list(SHELL_RULES.values()) + list(CLASS_SHELL_RULES.values()),
    }

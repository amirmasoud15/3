#!/usr/bin/env python3
"""Narrow, auditable API28->29 edits in decoded original TvSettings.

No stubs return success, no service/permission/SELinux bypass, no binary byte
replacement. Helpers are app-local; framework and vendor are not replaced.
"""
import re

BRIDGE='Lorg/arena/tvsettings/compat/QBridge;->'
METHODS={
 'Landroid/app/AppOpsManager$OpEntry;->getDuration()I':'getDuration(Ljava/lang/Object;)I',
 'Landroid/content/pm/IPackageManager;->installExistingPackageAsUser(Ljava/lang/String;III)I':'installExistingPackageAsUser(Ljava/lang/Object;Ljava/lang/String;III)I',
 'Landroid/hardware/usb/IUsbManager;->clearUsbDebuggingKeys()V':'clearUsbDebuggingKeys(Ljava/lang/Object;)V',
 'Landroid/net/ConnectivityManager;->setAlwaysOnVpnPackageForUser(ILjava/lang/String;Z)Z':'setAlwaysOnVpnPackageForUser(Ljava/lang/Object;ILjava/lang/String;Z)Z',
 'Lcom/android/internal/widget/ILockSettings;->checkCredential(Ljava/lang/String;IILcom/android/internal/widget/ICheckCredentialProgressCallback;)Lcom/android/internal/widget/VerifyCredentialResponse;':'checkCredential(Ljava/lang/Object;Ljava/lang/String;IILjava/lang/Object;)Lcom/android/internal/widget/VerifyCredentialResponse;',
 'Lcom/android/internal/widget/LockPatternUtils;->clearLock(Ljava/lang/String;I)V':'clearLock(Ljava/lang/Object;Ljava/lang/String;I)V',
 'Lcom/android/internal/widget/LockPatternUtils;->saveLockPassword(Ljava/lang/String;Ljava/lang/String;II)V':'saveLockPassword(Ljava/lang/Object;Ljava/lang/String;Ljava/lang/String;II)V',
}
TYPES={
 'Lcom/android/internal/inputmethod/InputMethodUtils':'Lorg/arena/tvsettings/compat/InputMethodUtils',
 'Landroid/os/storage/StorageVolume$ScopedAccessProviderContract;':'Lorg/arena/tvsettings/compat/ScopedAccessContract;',
 'Llibcore/util/TimeZoneFinder;':'Llibcore/timezone/TimeZoneFinder;',
}
MODEL='Landroid/os/Build;->USER_MODEL:Ljava/lang/String;'


def bluetooth_profile_reads(text):
    """Q SettingsLib uses supported profile capabilities instead of Pie bool.
    Match both exact assignments, preserve registers, and reject other reads.
    """
    owner='Lcom/android/settingslib/bluetooth/LocalBluetoothProfileManager;'
    if not re.search(r'^\.class[^\n]* '+re.escape(owner)+r'$',text,re.M):return text,{}
    between=r'(?:[ \t]*(?:\.line[^\n]*|#[^\n]*)?\n)*'
    pattern=(r'(?P<indent>^[ \t]*)invoke-virtual(?P<range>/range)?[ \t]+(?P<regs>\{[^}\n]*\}),[ \t]*'
             r'Landroid/content/res/Resources;->getBoolean\(I\)Z\n'+between+
             r'[ \t]*move-result (?P<result>[vp][0-9]+)\n'+between+
             r'[ \t]*iput-boolean (?P=result),[ \t]*[vp][0-9]+,[ \t]*'+re.escape(owner)+r'->(?P<field>mUsePbapPce|mUseMapClient):Z')
    counts={}
    def replacement(m):
        field=m['field'];method='isPbapClientSupported' if field=='mUsePbapPce' else 'isMapClientSupported'
        counts[field]=counts.get(field,0)+1
        tail=m[0][m[0].index('\n'):]
        return m['indent']+'invoke-static'+(m['range'] or '')+' '+m['regs']+', '+BRIDGE+method+'(Ljava/lang/Object;I)Z'+tail
    text=re.sub(pattern,replacement,text,flags=re.M)
    if counts!={'mUsePbapPce':1,'mUseMapClient':1} or 'Landroid/content/res/Resources;->getBoolean(I)Z' in text:
        raise ValueError('Unexpected Bluetooth legacy profile resource read pattern')
    return text,counts


def transform(text,resource_map):
    text,bluetooth=bluetooth_profile_reads(text)
    resource_map=dict(resource_map)
    if bluetooth:
        resource_map[0x011200e8]=0  # unused legacy int argument after both reads become capability queries
    stats={'methods':{},'types':{},'model_field_reads':0,'resource_constants':{},'bluetooth_profile_reads':bluetooth}
    for old,new in TYPES.items():
        count=text.count(old)
        if count:stats['types'][old]=count;text=text.replace(old,new)
    lines=text.splitlines();out=[];array4=False
    for line in lines:
        for old,new in METHODS.items():
            if old not in line:continue
            pattern=r'^([ \t]*)invoke-(?:virtual|interface)(/range)?[ \t]+(\{[^}\n]*\}),[ \t]*'+re.escape(old)+r'([ \t]*(?:#.*)?)$'
            m=re.fullmatch(pattern,line)
            if not m:raise ValueError('Unexpected legacy invocation syntax: '+old)
            line=m[1]+'invoke-static'+(m[2] or '')+' '+m[3]+', '+BRIDGE+new+m[4]
            stats['methods'][old]=stats['methods'].get(old,0)+1
        if MODEL in line:
            m=re.fullmatch(r'([ \t]*)sget-object[ \t]+([vp][0-9]+),[ \t]*'+re.escape(MODEL)+r'[ \t]*(?:#.*)?',line)
            if not m:raise ValueError('Unexpected stock model field access syntax')
            line=m[1]+'invoke-static {}, '+BRIDGE+'getUserModel()Ljava/lang/String;\n'+m[1]+'move-result-object '+m[2]
            stats['model_field_reads']+=1
        if re.fullmatch(r'\s*\.array-data\s+4\s*',line):array4=True
        if re.fullmatch(r'\s*\.end array-data\s*',line):array4=False
        numeric=re.search(r'(?<![A-Za-z0-9_])0x0?1[0-9a-fA-F]{6}\b',line)
        if numeric:
            old=int(numeric[0],16)
            if old in resource_map and resource_map[old]!=old:
                if not (re.match(r'\s*const(?:/high16)?\s',line) or re.match(r'\s*\.field\s.*:I\s*=\s*0x',line) or (array4 and re.fullmatch(r'\s*0x[0-9a-fA-F]+\s*',line))):
                    raise ValueError('Changed framework resource ID in unreviewed smali context: '+hex(old))
                new=resource_map[old]
                if new is None:raise ValueError('Referenced framework resource name is absent in Android10: '+hex(old))
                line=line[:numeric.start()]+hex(new)+line[numeric.end():]
                line=re.sub(r'^(\s*)const/high16\b',r'\1const',line)
                key=hex(old)+'->'+hex(new)
                stats['resource_constants'][key]=stats['resource_constants'].get(key,0)+1
        out.append(line)
    return '\n'.join(out)+'\n',stats


def absent_resource_constants(root,resource_map):
    result={}
    for path in sorted(root.glob('smali*/**/*.smali')):
        for line in path.read_text().splitlines():
            if re.match(r'\s*(?:#|const-string)',line):continue
            for text in re.findall(r'(?<![A-Za-z0-9_])0x0?1[0-9a-fA-F]{6}\b',line):
                value=int(text,16)
                if value in resource_map and resource_map[value] is None:
                    result.setdefault(value,set()).add(str(path.relative_to(root)))
    return result


def patch_tree(root,resource_map):
    combined={'methods':{},'types':{},'model_field_reads':0,'resource_constants':{},'files_changed':0,'bluetooth_profile_reads':{}}
    files=sorted(root.glob('smali*/**/*.smali'))
    if not files or len(files)>20000:raise ValueError('Unexpected decoded smali tree')
    for path in files:
        original=path.read_text();new,stats=transform(original,resource_map)
        if original!=new:
            path.write_text(new);combined['files_changed']+=1
        combined['model_field_reads']+=stats['model_field_reads']
        for kind in ('methods','types','resource_constants','bluetooth_profile_reads'):
            for key,value in stats[kind].items():combined[kind][key]=combined[kind].get(key,0)+value
    if set(combined['methods'])!=set(METHODS) or set(combined['types'])!=set(TYPES) or combined['model_field_reads']==0:
        raise ValueError('Original APK callsite set differs from the audited port plan')
    return combined

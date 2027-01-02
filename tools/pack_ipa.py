import zipfile, os, sys, shutil, struct, plistlib, argparse

def add_lc_load_dylib(macho_path: str, dylib_install_name: str):
    """Append LC_LOAD_DYLIB to an arm64 Mach-O header (pure Python, cross-platform)."""
    data = bytearray(open(macho_path, 'rb').read())
    magic, cputype, cpusub, filetype, ncmds, sizeofcmds, flags, reserved = struct.unpack_from('<IIIIIIII', data, 0)
    if magic != 0xfeedfacf:
        raise RuntimeError(f'Not a 64-bit Mach-O: {hex(magic)}')

    name_bytes = dylib_install_name.encode('utf-8') + b'\x00'
    if name_bytes in data[32 : 32 + sizeofcmds]:
        print('[SKIP] LC_LOAD_DYLIB already present:', dylib_install_name)
        return

    cmdsize = (24 + len(name_bytes) + 7) & ~7
    pad = b'\x00' * (cmdsize - 24 - len(name_bytes))
    lc = struct.pack('<IIIIII', 0xC, cmdsize, 24, 2, 0x10000, 0x10000) + name_bytes + pad

    insert_pos = 32 + sizeofcmds
    if any(b != 0 for b in data[insert_pos : insert_pos + cmdsize]):
        raise RuntimeError('Not enough zero padding after load commands in Mach-O header!')

    data[insert_pos : insert_pos + cmdsize] = lc
    struct.pack_into('<II', data, 16, ncmds + 1, sizeofcmds + cmdsize)
    open(macho_path, 'wb').write(data)
    print(f'[OK] Added LC_LOAD_DYLIB ({cmdsize} B) -> {dylib_install_name}')

def pack_ipa(src_ipa: str, dylib_path: str, out_ipa: str, spoof_ver: str = '19.7.6', build_ver: str = '', strip_plugins: bool = False, sync_binary_versions: bool = False):
    work = os.path.splitext(out_ipa)[0] + '_work'
    if os.path.exists(work):
        shutil.rmtree(work)
    with zipfile.ZipFile(src_ipa, 'r') as z:
        z.extractall(work)

    payload_dir = os.path.join(work, 'Payload')
    app_dir = os.path.join(payload_dir, next(d for d in os.listdir(payload_dir) if d.endswith('.app')))
    fw_dir = os.path.join(app_dir, 'Frameworks')
    os.makedirs(fw_dir, exist_ok=True)

    dylib_name = os.path.basename(dylib_path)
    shutil.copy2(dylib_path, os.path.join(fw_dir, dylib_name))

    main_bin = os.path.join(app_dir, os.path.splitext(os.path.basename(app_dir))[0])
    add_lc_load_dylib(main_bin, f'@executable_path/Frameworks/{dylib_name}')

    # Optional: strip PlugIns (e.g. notification.service.appex) for SideStore / AltStore free Apple ID compatibility
    if strip_plugins:
        plugins_dir = os.path.join(app_dir, 'PlugIns')
        if os.path.exists(plugins_dir):
            shutil.rmtree(plugins_dir)
            print('[OK] Stripped PlugIns/ for SideStore/AltStore single-AppID signing')

    # By default preserve Data/globalgamemanagers, Data/Managed/Metadata/global-metadata.dat, and
    # PlugIns/notification.service.appex/Info.plist untouched so UnityFramework @ 0x26a4e8 (TraveDir raw svc #0x80)
    # sees authentic App Store MD5 checksums. Only overwrite if --sync-binary-versions is explicitly requested.
    if sync_binary_versions:
        old_v = b'19.6.4'
        new_v = spoof_ver.encode('ascii')
        if len(new_v) == len(old_v):
            bin_targets = [
                os.path.join(app_dir, 'PlugIns', 'notification.service.appex', 'Info.plist'),
                os.path.join(app_dir, 'Data', 'globalgamemanagers'),
                os.path.join(app_dir, 'Data', 'Managed', 'Metadata', 'global-metadata.dat'),
            ]
            for vp in bin_targets:
                if os.path.exists(vp):
                    buf = bytearray(open(vp, 'rb').read())
                    cnt = 0
                    pos = 0
                    while True:
                        idx = buf.find(old_v, pos)
                        if idx == -1:
                            break
                        buf[idx:idx+len(old_v)] = new_v
                        cnt += 1
                        pos = idx + len(new_v)
                    if cnt > 0:
                        open(vp, 'wb').write(buf)
                        print(f'[OK] Synced version 19.6.4 -> {spoof_ver} ({cnt} hits) in {os.path.relpath(vp, app_dir)}')
    else:
        print('[KEEP] Preserving PlugIns Info.plist, Data/globalgamemanagers, Data/Managed/Metadata/global-metadata.dat for TraveDir MD5 integrity')

    # Update main Info.plist cleanly via plistlib (supports monotonic buildVersion for SideStore/AltStore updates)
    info_plist = os.path.join(app_dir, 'Info.plist')
    if os.path.exists(info_plist):
        with open(info_plist, 'rb') as f:
            pl = plistlib.load(f)
        pl['CFBundleShortVersionString'] = spoof_ver
        pl['CFBundleVersion'] = build_ver if build_ver else spoof_ver
        with open(info_plist, 'wb') as f:
            plistlib.dump(pl, f, fmt=plistlib.FMT_BINARY)
        print(f"[OK] Info.plist updated: CFBundleShortVersionString={pl['CFBundleShortVersionString']}, CFBundleVersion={pl['CFBundleVersion']}")

    with zipfile.ZipFile(out_ipa, 'w', zipfile.ZIP_DEFLATED) as zout:
        for root, _, files in os.walk(work):
            for f in files:
                full = os.path.join(root, f)
                arc = os.path.relpath(full, work).replace('\\', '/')
                zout.write(full, arc)
    shutil.rmtree(work, ignore_errors=True)
    print(f'[DONE] Repacked IPA ready: {out_ipa}')

if __name__ == '__main__':
    ap = argparse.ArgumentParser(description='Repack decrypted IPA with dylib and version sync')
    ap.add_argument('src_ipa')
    ap.add_argument('dylib_path')
    ap.add_argument('out_ipa')
    ap.add_argument('--version', default='19.7.6', help='Spoofed CFBundleShortVersionString (6 bytes for binary sync)')
    ap.add_argument('--build-version', default='', help='Monotonic CFBundleVersion for SideStore/AltStore updates')
    ap.add_argument('--strip-plugins', action='store_true', help='Remove PlugIns/ app extensions for SideStore free IDs')
    ap.add_argument('--sync-binary-versions', action='store_true', help='Patch 19.6.4->version in PlugIns/Info.plist, globalgamemanagers, and global-metadata.dat')
    args = ap.parse_args()
    pack_ipa(args.src_ipa, args.dylib_path, args.out_ipa, args.version, args.build_version, args.strip_plugins, args.sync_binary_versions)

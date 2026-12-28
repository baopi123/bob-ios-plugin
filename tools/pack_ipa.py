import zipfile, os, sys, shutil, struct

def add_lc_load_dylib(macho_path: str, dylib_install_name: str):
    """Append LC_LOAD_DYLIB to an arm64 Mach-O header (pure Python, works on Windows)."""
    data = bytearray(open(macho_path, 'rb').read())
    magic, cputype, cpusub, filetype, ncmds, sizeofcmds, flags, reserved = struct.unpack_from('<IIIIIIII', data, 0)
    if magic != 0xfeedfacf:
        raise RuntimeError(f'Not a 64-bit Mach-O: {hex(magic)}')

    name_bytes = dylib_install_name.encode('utf-8') + b'\x00'
    if name_bytes in data[32 : 32 + sizeofcmds]:
        print('[SKIP] LC_LOAD_DYLIB already present:', dylib_install_name)
        return

    # LC_LOAD_DYLIB = 0xC, header = 24 bytes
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

def pack_ipa(src_ipa: str, dylib_path: str, out_ipa: str):
    work = os.path.splitext(out_ipa)[0] + '_work'
    if os.path.exists(work):
        shutil.rmtree(work)
    with zipfile.ZipFile(src_ipa, 'r') as z:
        z.extractall(work)

    payload = os.path.join(work, 'Payload')
    app_dir = os.path.join(payload, next(d for d in os.listdir(payload) if d.endswith('.app')))
    fw_dir = os.path.join(app_dir, 'Frameworks')
    os.makedirs(fw_dir, exist_ok=True)

    dylib_name = os.path.basename(dylib_path)
    shutil.copy2(dylib_path, os.path.join(fw_dir, dylib_name))

    main_bin = os.path.join(app_dir, os.path.splitext(os.path.basename(app_dir))[0])
    add_lc_load_dylib(main_bin, f'@executable_path/Frameworks/{dylib_name}')

    # Sync all 4 equal-length 6-byte version strings (19.6.4 -> 19.7.6) across the bundle
    ver_targets = [
        os.path.join(app_dir, 'Info.plist'),
        os.path.join(app_dir, 'PlugIns', 'notification.service.appex', 'Info.plist'),
        os.path.join(app_dir, 'Data', 'globalgamemanagers'),
        os.path.join(app_dir, 'Data', 'Managed', 'Metadata', 'global-metadata.dat'),
    ]
    old_v, new_v = b'19.6.4', b'19.7.6'
    for vp in ver_targets:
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
                print(f'[OK] Synced version 19.6.4 -> 19.7.6 ({cnt} hits) in {os.path.relpath(vp, app_dir)}')

    with zipfile.ZipFile(out_ipa, 'w', zipfile.ZIP_DEFLATED) as zout:
        for root, _, files in os.walk(work):
            for f in files:
                full = os.path.join(root, f)
                arc = os.path.relpath(full, work).replace('\\', '/')
                zout.write(full, arc)
    print(f'[DONE] Repacked IPA ready for GBox/ESign: {out_ipa}')

if __name__ == '__main__':
    if len(sys.argv) != 4:
        print('Usage: python pack_ipa.py <decrypted.ipa> <libbob_plugin.dylib> <out.ipa>')
        sys.exit(1)
    pack_ipa(sys.argv[1], sys.argv[2], sys.argv[3])

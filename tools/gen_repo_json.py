import json, os, argparse
from datetime import datetime, timezone

def update_repo_json(
    out_path: str,
    version: str,
    build_version: str,
    download_url: str,
    size_bytes: int,
    changelog: str,
    repo_owner: str = 'baopi123',
    repo_name: str = 'bob-ios-plugin',
):
    now_iso = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    icon_url = f'https://raw.githubusercontent.com/{repo_owner}/{repo_name}/main/assets/app_icon.png'
    source_url = f'https://raw.githubusercontent.com/{repo_owner}/{repo_name}/main/apps.json'

    existing_versions = []
    if os.path.exists(out_path):
        try:
            old = json.load(open(out_path, 'r', encoding='utf-8'))
            apps = old.get('apps', [])
            if apps and isinstance(apps[0].get('versions'), list):
                existing_versions = apps[0]['versions']
        except Exception:
            pass

    new_entry = {
        'version': version,
        'buildVersion': build_version,
        'date': now_iso,
        'localizedDescription': changelog,
        'downloadURL': download_url,
        'size': size_bytes,
        'minOSVersion': '13.0',
    }

    # Deduplicate same buildVersion and keep newest 10 releases
    filtered = [v for v in existing_versions if str(v.get('buildVersion', '')) != str(build_version)]
    versions = [new_entry] + filtered[:9]

    repo = {
        'name': 'Bob Ultra iOS Source',
        'subtitle': 'Automated SideStore / AltStore / ESign Source',
        'description': '自动编译打包发布的 Bob iOS 插件软件源，支持 SideStore / AltStore / 全能签 / GBox 一键更新。',
        'identifier': f'com.{repo_owner}.bob-ios-source',
        'sourceURL': source_url,
        'iconURL': icon_url,
        'tintColor': '#14B8A6',
        'apps': [
            {
                'name': '球球大作战 Ultra',
                'bundleIdentifier': 'com.juzi.balls',
                'developerName': repo_owner,
                'subtitle': f'Ultra v{build_version} · 自动云端打包',
                'localizedDescription': (
                    '内置 Bob iOS Ultra 插件（横屏悬浮窗、视野滑动调节、吐球/16分/6大花式合球宏、'
                    '去皮美化、摇杆增强、按钮自由拖动与大小记忆、去强制更新与环境兼容保护）。'
                ),
                'iconURL': icon_url,
                'tintColor': '#14B8A6',
                'category': 'games',
                # Classic AltStore / ESign top-level fields (for maximum compatibility)
                'version': version,
                'buildVersion': build_version,
                'versionDate': now_iso,
                'versionDescription': changelog,
                'downloadURL': download_url,
                'size': size_bytes,
                # AltStore / SideStore 2.0 multi-version list
                'versions': versions,
                'appPermissions': {
                    'entitlements': [],
                    'privacy': {},
                },
            }
        ],
        'news': [
            {
                'title': f'新版本发布 (Build {build_version})',
                'identifier': f'release-{build_version}',
                'caption': changelog,
                'date': now_iso,
                'tintColor': '#14B8A6',
                'notify': True,
                'appID': 'com.juzi.balls',
            }
        ],
    }

    with open(out_path, 'w', encoding='utf-8') as f:
        json.dump(repo, f, ensure_ascii=False, indent=2)
    print(f'[OK] Updated {out_path} -> version={version} build={build_version} size={size_bytes}')

if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--out', default='apps.json')
    ap.add_argument('--version', required=True)
    ap.add_argument('--build-version', required=True)
    ap.add_argument('--download-url', required=True)
    ap.add_argument('--size', type=int, required=True)
    ap.add_argument('--changelog', default='Automated build')
    args = ap.parse_args()
    update_repo_json(args.out, args.version, args.build_version, args.download_url, args.size, args.changelog)

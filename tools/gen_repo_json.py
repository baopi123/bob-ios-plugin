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
    icon_url = f'https://cdn.jsdelivr.net/gh/{repo_owner}/{repo_name}@main/assets/app_icon.png'
    source_url = f'https://raw.githubusercontent.com/{repo_owner}/{repo_name}/main/apps.json'

    latest_ver = {
        'version': version,
        'buildVersion': str(build_version),
        'date': now_iso,
        'localizedDescription': changelog,
        'downloadURL': download_url,
        'size': int(size_bytes),
        'minOSVersion': '13.0',
    }

    # Keep a single unique version entry to prevent SideStore/AltStore/ESign duplicate-version rejection
    repo = {
        'name': 'Bob Ultra iOS',
        'subtitle': 'SideStore / AltStore / ESign Source',
        'description': '自动编译打包发布的球球大作战 Ultra iOS 软件源。',
        'identifier': f'com.{repo_owner}.bob-ios-source',
        'sourceURL': source_url,
        'iconURL': icon_url,
        'tintColor': '14B8A6',
        'apps': [
            {
                'name': '球球大作战 Ultra',
                'bundleIdentifier': 'com.juzi.balls',
                'developerName': repo_owner,
                'subtitle': f'Ultra Build #{build_version}',
                'localizedDescription': (
                    '内置 Bob iOS Ultra 插件（横屏悬浮窗、视野滑动调节、吐球/16分/6大花式合球宏、'
                    '去皮美化、摇杆增强、按钮自由拖动与大小记忆、去强制更新与环境兼容保护）。'
                ),
                'iconURL': icon_url,
                'tintColor': '14B8A6',
                'category': 'games',
                'version': version,
                'buildVersion': str(build_version),
                'versionDate': now_iso,
                'versionDescription': changelog,
                'downloadURL': download_url,
                'size': int(size_bytes),
                'screenshotURLs': [],
                'screenshots': [],
                'versions': [latest_ver],
                'appPermissions': {
                    'entitlements': [],
                    'privacy': {},
                },
            }
        ],
        'news': [],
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

"""
Instagram Profil Bilgisi Çekme — fasthttpc ile

Kullanım:
    python instagram_profile.py <kullanici_adi>

Örnek:
    python instagram_profile.py instagram
"""

import sys
import json
import re
from fasthttpc import Session, Timeout


def get_instagram_profile(username: str) -> dict | None:
    """Instagram profil bilgilerini çeker ve dict olarak döndürür."""

    url = f"https://www.instagram.com/api/v1/users/web_profile_info/?username={username}"

    with Session(impersonate="chrome_131", timeout=Timeout(connect=10, read=30)) as s:
        # Instagram ana sayfasına önce bir istek atıp cookie alalım
        s.get("https://www.instagram.com/", headers={
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        })

        # Profil bilgisi API isteği
        r = s.get(url, headers={
            "X-IG-App-ID": "936619743392459",
            "X-Requested-With": "XMLHttpRequest",
            "Referer": f"https://www.instagram.com/{username}/",
            "Accept": "*/*",
        })

        if r.status_code == 404:
            print(f"Kullanıcı bulunamadı: {username}")
            return None

        if r.status_code != 200:
            print(f"Hata: HTTP {r.status_code}")
            print(f"Yanıt: {r.text()[:500]}")
            return None

        try:
            return r.json()
        except Exception:
            pass

    # API çalışmazsa HTML'den çekmeyi deneyelim
    with Session(impersonate="chrome_131", timeout=Timeout(connect=10, read=30)) as s:
        r = s.get(
            f"https://www.instagram.com/{username}/",
            headers={
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            },
        )

        if r.status_code != 200:
            print(f"Hata: HTTP {r.status_code}")
            return None

        html = r.text()

        # SharedData JSON bloğunu HTML içinden çıkar
        patterns = [
            r'<script type="application/ld\+json">(.*?)</script>',
            r'"ProfilePage":\[(.*?)\]',
            r'"graphql"\s*:\s*(\{.*?"user".*?\})\s*[,}]',
        ]

        for pattern in patterns:
            match = re.search(pattern, html, re.DOTALL)
            if match:
                try:
                    data = json.loads(match.group(1))
                    return data
                except (json.JSONDecodeError, IndexError):
                    continue

        # Meta tag'lerden temel bilgileri çıkar
        meta_info = {}
        title_match = re.search(r'<title>(.*?)</title>', html)
        if title_match:
            meta_info["title"] = title_match.group(1)

        desc_match = re.search(
            r'<meta\s+(?:name|property)="(?:description|og:description)"\s+content="(.*?)"',
            html,
        )
        if desc_match:
            meta_info["description"] = desc_match.group(1)

            # "1,234 Followers, 567 Following, 89 Posts" formatını ayrıştır
            numbers = re.findall(r'([\d,.KkMm]+)\s+(Followers|Following|Posts)', desc_match.group(1))
            for value, label in numbers:
                meta_info[label.lower()] = value

        img_match = re.search(r'<meta\s+property="og:image"\s+content="(.*?)"', html)
        if img_match:
            meta_info["profile_pic_url"] = img_match.group(1)

        if meta_info:
            return meta_info

        print("Profil bilgisi HTML'den çıkarılamadı.")
        print("Instagram giriş yapmanızı istiyor olabilir.")
        return None


def print_profile(data: dict, username: str) -> None:
    """Profil bilgilerini güzel formatlı olarak yazdırır."""

    print("\n" + "=" * 50)
    print(f"  Instagram Profili: @{username}")
    print("=" * 50)

    # API yanıtı (web_profile_info)
    user = data.get("data", {}).get("user") or data.get("user")
    if user:
        print(f"  Ad           : {user.get('full_name', '-')}")
        print(f"  Kullanıcı    : @{user.get('username', username)}")
        print(f"  Biyografi    : {user.get('biography', '-')}")
        print(f"  Takipçi      : {user.get('edge_followed_by', {}).get('count', user.get('follower_count', '-'))}")
        print(f"  Takip        : {user.get('edge_follow', {}).get('count', user.get('following_count', '-'))}")
        print(f"  Gönderi      : {user.get('edge_owner_to_timeline_media', {}).get('count', user.get('media_count', '-'))}")
        print(f"  Onaylı       : {'Evet' if user.get('is_verified') else 'Hayır'}")
        print(f"  Gizli        : {'Evet' if user.get('is_private') else 'Hayır'}")
        print(f"  Profil Resmi : {user.get('profile_pic_url_hd', user.get('profile_pic_url', '-'))}")

        external_url = user.get("external_url")
        if external_url:
            print(f"  Web Sitesi   : {external_url}")

        category = user.get("category_name")
        if category:
            print(f"  Kategori     : {category}")

    # ld+json veya meta tag yanıtı
    elif "title" in data or "description" in data:
        print(f"  Başlık       : {data.get('title', '-')}")
        print(f"  Açıklama     : {data.get('description', '-')}")
        if "followers" in data:
            print(f"  Takipçi      : {data['followers']}")
        if "following" in data:
            print(f"  Takip        : {data['following']}")
        if "posts" in data:
            print(f"  Gönderi      : {data['posts']}")
        if "profile_pic_url" in data:
            print(f"  Profil Resmi : {data['profile_pic_url']}")

    # Bilinmeyen format — ham JSON göster
    else:
        print(json.dumps(data, indent=2, ensure_ascii=False)[:2000])

    print("=" * 50 + "\n")


def main():
    if len(sys.argv) < 2:
        print("Kullanım: python instagram_profile.py <kullanici_adi>")
        print("Örnek:    python instagram_profile.py instagram")
        sys.exit(1)

    username = sys.argv[1].lstrip("@").strip("/").split("/")[-1]
    print(f"\n@{username} profili çekiliyor...")

    data = get_instagram_profile(username)
    if data:
        print_profile(data, username)
    else:
        print("Profil bilgisi alınamadı.")
        sys.exit(1)


if __name__ == "__main__":
    main()

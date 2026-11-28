import os
import sys
import json
import time
import urllib.request
import urllib.error
from datetime import datetime

if os.name == "nt":
    import msvcrt

    def get_key():
        ch = msvcrt.getch()
        if ch in (b"\x00", b"\xe0"):
            code = msvcrt.getch()
            if code == b"H": return "UP"
            if code == b"P": return "DOWN"
            return ""
        if ch == b" ": return "SPACE"
        if ch in (b"\r", b"\n"): return "ENTER"
        if ch in (b"q", b"Q"): return "QUIT"
        if ch == b"\x03": raise KeyboardInterrupt
        return ""
else:
    import termios
    import tty

    def get_key():
        fd = sys.stdin.fileno()
        old = termios.tcgetattr(fd)
        try:
            tty.setraw(fd)
            ch = sys.stdin.read(1)
            if ch == "\x1b":
                ch2 = sys.stdin.read(2)
                if ch2 == "[A": return "UP"
                if ch2 == "[B": return "DOWN"
            if ch == " ": return "SPACE"
            if ch in ("\r", "\n"): return "ENTER"
            if ch.lower() == "q": return "QUIT"
        finally:
            termios.tcsetattr(fd, termios.TCSADRAIN, old)
        return ""

API = "https://api.mullvad.net"
HEADERS = {
    "Accept": "application/json",
    "Content-Type": "application/json",
    "User-Agent": "MullvadVPN/2024.1 (Windows NT 10.0; Win64; x64)"
}


class Sentry:
    def __init__(self, account: str):
        self.account = account.replace(" ", "").replace("-", "").strip()
        self.token = ""
        self.keys = set()
        self.kept = []

    def auth(self) -> bool:
        print("> Checking...")
        data = json.dumps({"account_number": self.account}).encode()
        req = urllib.request.Request(f"{API}/auth/v1/token", data=data, headers=HEADERS)

        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                if r.status == 200:
                    self.token = json.loads(r.read().decode()).get("access_token", "")
        except urllib.error.HTTPError as e:
            err = e.read().decode(errors="ignore")
            if e.code == 429 or "THROTTLED" in err:
                print("> Ratelimited. Try again in a couple seconds.")
            else:
                print("> Invalid key.")
            input("Press enter to exit.")
            return False
        except Exception:
            print("> Connection error.")
            input("Press enter to exit.")
            return False

        if not self.token:
            print("> Invalid key.")
            input("Press enter to exit.")
            return False

        print(f"> Valid. Token: {self.token[:12]}...")

        req = urllib.request.Request(
            f"{API}/accounts/v1/accounts/me",
            headers=dict(HEADERS, Authorization=f"Bearer {self.token}")
        )

        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                if r.status == 200:
                    expiry = json.loads(r.read().decode()).get("expiry", "Unknown")
                    days = 0
                    try:
                        exp = datetime.fromisoformat(expiry.replace("Z", "+00:00"))
                        days = max(0, (exp - datetime.now(exp.tzinfo)).days)
                    except Exception:
                        pass
                    print(f"> Info | Paid Until:   {expiry} ({days} days remaining)")
                    time.sleep(1.0)
                    return True
        except Exception:
            pass

        return True

    def devices(self) -> list:
        req = urllib.request.Request(
            f"{API}/accounts/v1/devices",
            headers=dict(HEADERS, Authorization=f"Bearer {self.token}")
        )

        try:
            with urllib.request.urlopen(req, timeout=8) as r:
                if r.status == 200:
                    return json.loads(r.read().decode())
        except Exception:
            pass
        return []

    def remove(self, dev_id: str) -> bool:
        req = urllib.request.Request(
            f"{API}/accounts/v1/devices/{dev_id}",
            headers=dict(HEADERS, Authorization=f"Bearer {self.token}"),
            method="DELETE"
        )

        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status in (200, 204)
        except Exception:
            return False

    def date(self, s: str) -> str:
        try:
            return datetime.fromisoformat(s.replace("Z", "+00:00")).strftime("%b %d, %Y")
        except Exception:
            return s[:10] if s else "Unknown"

    def pick(self, devices: list) -> list:
        if not devices:
            print("\n> No active devices found on this account.")
            return []

        pos = 0
        picked = [False] * len(devices)
        acc = f"{self.account[:4]}****{self.account[-4:]}" if len(self.account) >= 8 else self.account

        while True:
            os.system("cls" if os.name == "nt" else "clear")
            print(f" Account: {acc} | Active Devices: {len(devices)}/5\n")
            print("Hint: Use arrow keys to move and space to select :)\n")

            for i, dev in enumerate(devices):
                mark = "[X]" if picked[i] else "[ ]"
                arrow = "> " if i == pos else "  "
                name = dev.get("name", "Unknown")
                created = self.date(dev.get("created", ""))
                print(f"{arrow}{mark} {name:<16} | {created:<12} | {dev.get('pubkey', '')}")

            key = get_key()
            if key == "UP":
                pos = (pos - 1) % len(devices)
            elif key == "DOWN":
                pos = (pos + 1) % len(devices)
            elif key == "SPACE":
                picked[pos] = not picked[pos]
            elif key == "ENTER":
                break
            elif key == "QUIT":
                print("\n> Stopped.")
                sys.exit(0)

        return [d for d, p in zip(devices, picked) if p]

    def run(self):
        devices = self.devices()
        kept = self.pick(devices)

        self.kept = kept
        self.keys = {d.get("pubkey") for d in kept if d.get("pubkey")}

        os.system("cls" if os.name == "nt" else "clear")

        for dev in devices:
            pub = dev.get("pubkey", "")
            if pub not in self.keys:
                name = dev.get("name", "Unknown")
                short = pub[:16] + "..." if len(pub) > 16 else pub
                print(f"> Revoking session: {name} | Key: {short}")

                t = time.perf_counter()
                ok = self.remove(dev.get("id", ""))
                took = time.perf_counter() - t

                if ok:
                    print(f"> Revoked in {took:.2f}s.")
                else:
                    print("> Revocation failed.")

        print("\n> Initial purge done.")
        print("> Whitelist active:")
        for dev in kept:
            name = dev.get("name", "Unknown")
            created = self.date(dev.get("created", ""))
            print(f"{name:<16} | {created:<12} | {dev.get('pubkey', '')}")

        print("\n")

        scans = 0
        killed = 0
        start = time.time()

        try:
            while True:
                scans += 1

                for dev in self.devices():
                    pub = dev.get("pubkey", "")
                    if pub and pub not in self.keys:
                        print(f"\n> Detected new login: {dev.get('name', 'Unknown')} | Key: {pub}")

                        t = time.perf_counter()
                        ok = self.remove(dev.get("id", ""))
                        took = time.perf_counter() - t

                        if ok:
                            killed += 1
                            print(f"> Prevented login in {took:.2f}s.\n")
                        else:
                            print("> Kill signal failed. retrying...")
                            self.remove(dev.get("id", ""))

                up = int(time.time() - start)
                sys.stdout.write(f"\r> Sensor active: Uptime: {up // 3600}h {up % 3600 // 60}m {up % 60}s | Scans: {scans} | Whitelisted: {len(self.keys)} | Prevented Logins: {killed}   ")
                sys.stdout.flush()

                time.sleep(0.65)

        except KeyboardInterrupt:
            print("\n\n> Stopped.")


def main():
    os.system("cls" if os.name == "nt" else "clear")
    acc = input("Enter mullvad account number: ").strip()

    if not acc:
        print("> No account entered.")
        return

    s = Sentry(acc)
    if not s.auth():
        return

    s.run()


if __name__ == "__main__":
    main()

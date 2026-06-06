from androguard.misc import AnalyzeAPK
import hashlib
import os

apk_path = input("Enter the path to the APK file: ")
a, d, dx = AnalyzeAPK(apk_path)

print("\n--- APK PERMISSIONS ---")
for permission in a.get_permissions():
    print(f"[!] {permission}")

with open(apk_path, "rb") as f:
    file_bytes = f.read()
    md5_hash = hashlib.md5(file_bytes).hexdigest()
    sha1_hash = hashlib.sha1(file_bytes).hexdigest()
    sha256_hash = hashlib.sha256(file_bytes).hexdigest()

    print(f"MD5          : {md5_hash}")
    print(f"SHA-1        : {sha1_hash}")
    print(f"SHA-256      : {sha256_hash}")
    print("="*50)
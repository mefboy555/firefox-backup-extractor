import base64, json, getpass, struct
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import rsa, padding

FILE = input("enter the path to .html file")


def b64url_to_int(val):
    val += "=" * ((4 - len(val) % 4) % 4)
    return int.from_bytes(base64.urlsafe_b64decode(val), "big")

with open(FILE, "rb") as f:
    raw_file = f.read()

j_start = raw_file.find(b'{"version":')
j_end = raw_file.find(b"\n--", j_start)
meta = json.loads(raw_file[j_start:j_end].decode("utf-8"))
enc = meta["encConfig"]

salt = base64.b64decode(enc["salt"])
nonce = base64.b64decode(enc["nonce"])
wrapped_secrets = base64.b64decode(enc["wrappedSecrets"])
wrapped_key = base64.b64decode(enc["wrappedArchiveKeyMaterial"])

password = getpass.getpass("Enter the password to backup: ").encode("utf-8")

backup_key_bits = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=600_000).derive(password)
backup_auth_key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"backupkey-auth").derive(backup_key_bits)
backup_enc_key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"backupkey-enc-key").derive(backup_key_bits)

secrets = json.loads(AESGCM(backup_enc_key).decrypt(nonce, wrapped_secrets, None).decode("utf-8"))
jwk = secrets["privateKey"]

pub_nums = rsa.RSAPublicNumbers(e=b64url_to_int(jwk["e"]), n=b64url_to_int(jwk["n"]))
private_key = rsa.RSAPrivateNumbers(
    p=b64url_to_int(jwk["p"]), q=b64url_to_int(jwk["q"]), d=b64url_to_int(jwk["d"]),
    dmp1=b64url_to_int(jwk["dp"]), dmq1=b64url_to_int(jwk["dq"]), iqmp=b64url_to_int(jwk["qi"]),
    public_numbers=pub_nums,
).private_key()

archive_key_material = private_key.decrypt(
    wrapped_key,
    padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
)
archive_enc_key = HKDF(
    algorithm=hashes.SHA256(), length=32, salt=backup_auth_key, info=b"archive-enc-key"
).derive(archive_key_material)

zip_marker = raw_file.find(b'filename="archive.zip"')
data_start = raw_file.find(b"\n\n", zip_marker) + 2
data_end = raw_file.find(b"\n--", data_start)
b64_block = raw_file[data_start:data_end].strip()

lines = [ln.strip() for ln in b64_block.split(b"\n") if ln.strip()]
print(f"Undecoded base64: {len(lines)}")
print("leg of first 5 lines:", [len(x) for x in lines[:5]])
print("len of last 5 lines:", [len(x) for x in lines[-5:]])

aes_archive = AESGCM(archive_enc_key)
out_bytes = bytearray()

if len(lines) < 500:
    for idx, ln in enumerate(lines):
        ln_padded = ln + b"=" * ((4 - len(ln) % 4) % 4)
        ct = base64.b64decode(ln_padded)
        c_nonce = bytearray(16)
        struct.pack_into(">Q", c_nonce, 8, idx)
        if idx == len(lines) - 1:
            c_nonce[4] = 1
        try:
            pt = aes_archive.decrypt(bytes(c_nonce[4:]), ct, None)
            out_bytes.extend(pt)
        except Exception as e:
            print(f"Error on chank {idx} (len={len(ln)}): {e}")
            break
else:
    joined = b"".join(lines)
    B64_CHUNK = 1398124
    chunks_b64 = [joined[i:i+B64_CHUNK] for i in range(0, len(joined), B64_CHUNK)]
    for idx, b64_c in enumerate(chunks_b64):
        b64_c += b"=" * ((4 - len(b64_c) % 4) % 4)
        ct = base64.b64decode(b64_c)
        c_nonce = bytearray(16)
        struct.pack_into(">Q", c_nonce, 8, idx)
        if idx == len(chunks_b64) - 1:
            c_nonce[4] = 1
        try:
            pt = aes_archive.decrypt(bytes(c_nonce[4:]), ct, None)
            out_bytes.extend(pt)
        except Exception as e:
            print(f"Error on chank {idx} (len={len(b64_c)}): {e}")
            break

print(f"decrypted: {len(out_bytes)}")
if out_bytes:
    with open("decrypted_archive.bin", "wb") as f:
        f.write(out_bytes)
    print("first 16 bites (HEX):", bytes(out_bytes[:16]).hex())

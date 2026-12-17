import os

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

KEYS_DIR = "keys"


def main():
    os.makedirs(KEYS_DIR, exist_ok=True)

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    with open(os.path.join(KEYS_DIR, "private.pem"), "wb") as f:
        f.write(private_pem)
    with open(os.path.join(KEYS_DIR, "public.pem"), "wb") as f:
        f.write(public_pem)

    print("Ключі збережено: keys/private.pem, keys/public.pem")


if __name__ == "__main__":
    main()
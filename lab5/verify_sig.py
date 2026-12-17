"""Перевірка підпису публічним ключем RSA.

Використання: python verify_sig.py keys/public.pem data.txt signature.bin
"""
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding


def main():
    if len(sys.argv) != 4:
        print("Використання: python verify_sig.py <public.pem> <файл> <signature.bin>")
        sys.exit(1)

    public_path, data_path, sig_path = sys.argv[1:4]

    with open(public_path, "rb") as f:
        public_key = serialization.load_pem_public_key(f.read())

    with open(data_path, "rb") as f:
        data = f.read()

    with open(sig_path, "rb") as f:
        signature = f.read()

    try:
        public_key.verify(
            signature,
            data,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        print("OK: signature valid")
    except InvalidSignature:
        print("ERR: invalid signature")
        sys.exit(1)


if __name__ == "__main__":
    main()
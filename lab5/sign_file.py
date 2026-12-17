import sys

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding


def main():
    if len(sys.argv) != 4:
        print("Використання: python sign_file.py <private.pem> <файл> <signature.bin>")
        sys.exit(1)

    private_path, data_path, sig_path = sys.argv[1:4]

    with open(private_path, "rb") as f:
        private_key = serialization.load_pem_private_key(f.read(), password=None)

    with open(data_path, "rb") as f:
        data = f.read()

    # SHA-256 хешування виконується всередині sign()
    signature = private_key.sign(
        data,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )

    with open(sig_path, "wb") as f:
        f.write(signature)

    print(f"Підпис збережено у {sig_path} ({len(signature)} байт)")


if __name__ == "__main__":
    main()
from Crypto.Cipher import DES, DES3
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad
import hashlib
import base64


class DESCipher:
    
    def __init__(self, mode='DES'):
        self.mode = mode
        if mode == 'DES':
            self.key_size = 8  # DES uses 8 bytes (64 bits)
            self.block_size = DES.block_size  # 8 bytes
        else:  # 3DES
            self.key_size = 24  # 3DES uses 24 bytes (192 bits)
            self.block_size = DES3.block_size  # 8 bytes

    def derive_key(self, secret):
        """
        Derives a key from the secret using SHA256.
        """
        hashed = hashlib.sha256(secret.encode())
        return hashed.digest()[:self.key_size]

    def encrypt(self, plaintext, secret_key):
        """
        Encrypts plaintext using DES/3DES with CBC mode.
        Returns Base64-encoded (IV + ciphertext) and IV.
        """
        key = self.derive_key(secret_key)

        # Generate secure random IV
        iv = get_random_bytes(self.block_size)

        if self.mode == 'DES':
            cipher = DES.new(key, DES.MODE_CBC, iv)
        else:
            cipher = DES3.new(key, DES3.MODE_CBC, iv)

        padded_plaintext = pad(plaintext.encode(), self.block_size)
        ciphertext = cipher.encrypt(padded_plaintext)

        # Combine IV and ciphertext
        encrypted_data = iv + ciphertext

        return base64.b64encode(encrypted_data).decode(), iv

    def decrypt(self, encrypted_data, secret_key):
        """
        Decrypts Base64-encoded (IV + ciphertext) back to plaintext.
        """
        key = self.derive_key(secret_key)

        raw_data = base64.b64decode(encrypted_data)

        iv = raw_data[:self.block_size]
        ciphertext = raw_data[self.block_size:]

        if self.mode == 'DES':
            cipher = DES.new(key, DES.MODE_CBC, iv)
        else:
            cipher = DES3.new(key, DES3.MODE_CBC, iv)

        plaintext = unpad(cipher.decrypt(ciphertext), self.block_size)

        return plaintext.decode()


def print_separator():
    print("= - des.py:71" * 70)


def main():
    # --- Header ---
    print("DES Encryption and Decryption Implementation - des.py:76")
    print("Uses PyCryptodome library\n - des.py:77")
    print("DES Principles Applied: - des.py:78")
    print("DES (56bit effective key) / 3DES (168bit) supported - des.py:79")
    print("CBC mode - des.py:80")
    print("Random IV per encryption - des.py:81")
    print("PKCS7 padding - des.py:82")
    print("Userprovided secret key (visible)\n - des.py:83")

    print_separator()
    print("DES ENCRYPTION & DECRYPTION - des.py:86")
    print_separator()

    # --- Select DES Mode ---
    print("\nSelect DES Mode: - des.py:90")
    print("1. DES (Single DES  56bit effective key) - des.py:91")
    print("2. 3DES (Triple DES  168bit effective key) - des.py:92")

    choice = input("\nEnter choice (1-2) [default: 1]: ").strip()

    modes = {"1": "DES", "2": "3DES"}
    mode = modes.get(choice, "DES")

    print(f"\n✓ {mode} selected - des.py:99")

    cipher = DESCipher(mode)

    print_separator()

    # --- Manual Inputs ---
    plaintext = input("Enter plaintext message: ")
    if not plaintext:
        print("Plaintext cannot be empty. - des.py:108")
        return

    secret_key = input("Enter secret key (visible): ")
    if not secret_key:
        print("Secret key cannot be empty. - des.py:113")
        return

    print_separator()

    # --- Encryption ---
    print("ENCRYPTING... - des.py:119")
    encrypted, iv = cipher.encrypt(plaintext, secret_key)

    print("\nEncryption Successful! - des.py:122")
    print(f"\nPlaintext: {plaintext} - des.py:123")
    print(f"Secret Key (userprovided): {secret_key} - des.py:124")
    print(f"IV (randomly generated): {iv.hex()} - des.py:125")
    print(f"Ciphertext (Base64): {encrypted} - des.py:126")

    print_separator()

    # --- Decryption ---
    print("DECRYPTING... - des.py:131")
    decrypted = cipher.decrypt(encrypted, secret_key)

    print("\nDecryption Successful! - des.py:134")
    print(f"Decrypted Plaintext: {decrypted} - des.py:135")
    print(f"Match Check: {'YES' if decrypted == plaintext else 'NO'} - des.py:136")

    print_separator()

    # --- Technical Summary ---
    print("TECHNICAL DETAILS - des.py:141")
    print(f"Algorithm: {mode} - des.py:142")
    if mode == 'DES':
        print("Key Size: 8 bytes (56bit effective) - des.py:144")
    else:
        print("Key Size: 24 bytes (168bit effective) - des.py:146")
    print("Mode: CBC (Cipher Block Chaining) - des.py:147")
    print("Block Size: 8 bytes - des.py:148")
    print("Padding: PKCS7 - des.py:149")
    print("IV: Secure random (8 bytes) - des.py:150")
    print("Key Derivation: SHA256 - des.py:151")
    print("Encoding: Base64 - des.py:152")
    print_separator()

    # --- Security Note ---
    print("\n⚠️  SECURITY NOTE: - des.py:156")
    print("DES is considered cryptographically weak by modern standards. - des.py:157")
    print("For production use, consider AES instead. - des.py:158")
    print("3DES is more secure than DES but slower than AES. - des.py:159")
    print_separator()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nProgram interrupted. - des.py:167")
    except Exception as e:
        print(f"\nError: {e} - des.py:169")
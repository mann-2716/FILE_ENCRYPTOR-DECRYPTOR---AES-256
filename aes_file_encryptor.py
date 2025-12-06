#!/usr/bin/env python3
"""
AES-256 File Encryptor/Decryptor with a simple Tkinter GUI.
- Key derivation: PBKDF2-HMAC-SHA256
- Authenticated encryption: AESGCM (AES-256-GCM)
File format (binary):
  MAGIC(8) | salt(16) | nonce(12) | ciphertext...
MAGIC is b"AESGCMv1"
"""
import os
import tkinter as tk
from tkinter import filedialog, messagebox
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.backends import default_backend
import base64

MAGIC = b"AESGCMv1"  # 8 bytes header

# Parameters
SALT_SIZE = 16
NONCE_SIZE = 12
KDF_ITERATIONS = 390000  # large enough for security (adjust if needed)


def derive_key(password: str, salt: bytes) -> bytes:
    """Derive a 32-byte key from password and salt using PBKDF2-HMAC-SHA256."""
    password_bytes = password.encode('utf-8')
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=KDF_ITERATIONS,
        backend=default_backend()
    )
    return kdf.derive(password_bytes)


def encrypt_file(input_path: str, output_path: str, password: str) -> None:
    """Encrypt entire file with AES-GCM and write output with header."""
    salt = os.urandom(SALT_SIZE)
    key = derive_key(password, salt)
    aesgcm = AESGCM(key)
    nonce = os.urandom(NONCE_SIZE)

    # Read plaintext
    with open(input_path, 'rb') as f:
        plaintext = f.read()

    ciphertext = aesgcm.encrypt(nonce, plaintext, None)

    # Write header + salt + nonce + ciphertext
    with open(output_path, 'wb') as f:
        f.write(MAGIC)
        f.write(salt)
        f.write(nonce)
        f.write(ciphertext)


def decrypt_file(input_path: str, output_path: str, password: str) -> None:
    """Read header, derive key, decrypt, and write plaintext."""
    with open(input_path, 'rb') as f:
        header = f.read(len(MAGIC))
        if header != MAGIC:
            raise ValueError("File is not in the expected format or magic header mismatch.")
        salt = f.read(SALT_SIZE)
        nonce = f.read(NONCE_SIZE)
        ciphertext = f.read()

    key = derive_key(password, salt)
    aesgcm = AESGCM(key)
    plaintext = aesgcm.decrypt(nonce, ciphertext, None)

    with open(output_path, 'wb') as f:
        f.write(plaintext)


# --- GUI (Tkinter) ---
class App:
    def __init__(self, root):
        self.root = root
        root.title("AES-256 File Encryptor (AES-GCM)")
        root.geometry("520x220")
        root.resizable(False, False)

        # File selection
        self.file_label = tk.Label(root, text="No file chosen", anchor='w')
        self.file_label.pack(fill='x', padx=10, pady=(10,0))

        btn_frame = tk.Frame(root)
        btn_frame.pack(fill='x', padx=10, pady=6)
        tk.Button(btn_frame, text="Choose File", command=self.choose_file).pack(side='left')
        tk.Button(btn_frame, text="Clear", command=self.clear_file).pack(side='left', padx=8)

        # Password
        pw_frame = tk.Frame(root)
        pw_frame.pack(fill='x', padx=10, pady=6)
        tk.Label(pw_frame, text="Password:").pack(side='left')
        self.pw_entry = tk.Entry(pw_frame, show='*', width=38)
        self.pw_entry.pack(side='left', padx=(6,0))
        tk.Button(pw_frame, text="Show", command=self.toggle_show).pack(side='left', padx=6)
        self.showing = False

        # Buttons for actions
        action_frame = tk.Frame(root)
        action_frame.pack(fill='x', padx=10, pady=8)
        tk.Button(action_frame, text="Encrypt", width=15, command=self.encrypt_action).pack(side='left')
        tk.Button(action_frame, text="Decrypt", width=15, command=self.decrypt_action).pack(side='left', padx=8)
        tk.Button(action_frame, text="Open Folder", width=12, command=self.open_output_folder).pack(side='left')

        # Status
        self.status = tk.Label(root, text="Ready", anchor='w', fg='green')
        self.status.pack(fill='x', padx=10, pady=(6,0))

        # store chosen path
        self.chosen_file = None
        self.last_output_folder = os.path.expanduser("~")

    def choose_file(self):
        path = filedialog.askopenfilename(initialdir=self.last_output_folder)
        if path:
            self.chosen_file = path
            self.file_label.config(text=path)
            self.last_output_folder = os.path.dirname(path)
            self.status.config(text="File selected", fg='black')

    def clear_file(self):
        self.chosen_file = None
        self.file_label.config(text="No file chosen")
        self.status.config(text="Ready", fg='green')

    def toggle_show(self):
        if self.showing:
            self.pw_entry.config(show='*')
            self.showing = False
        else:
            self.pw_entry.config(show='')
            self.showing = True

    def encrypt_action(self):
        if not self._check_file_and_pw(): return
        out_path = filedialog.asksaveasfilename(defaultextension=".enc",
                                                initialdir=self.last_output_folder,
                                                title="Save encrypted file as")
        if not out_path: return
        try:
            encrypt_file(self.chosen_file, out_path, self.pw_entry.get())
            self.status.config(text=f"Encrypted → {out_path}", fg='green')
            messagebox.showinfo("Success", f"Encrypted file saved:\n{out_path}")
        except Exception as e:
            self.status.config(text="Encryption failed", fg='red')
            messagebox.showerror("Error", f"Encryption failed:\n{e}")

    def decrypt_action(self):
        if not self._check_file_and_pw(): return
        out_path = filedialog.asksaveasfilename(title="Save decrypted file as",
                                                initialdir=self.last_output_folder)
        if not out_path: return
        try:
            decrypt_file(self.chosen_file, out_path, self.pw_entry.get())
            self.status.config(text=f"Decrypted → {out_path}", fg='green')
            messagebox.showinfo("Success", f"Decrypted file saved:\n{out_path}")
        except Exception as e:
            self.status.config(text="Decryption failed", fg='red')
            messagebox.showerror("Error", f"Decryption failed:\n{e}")

    def open_output_folder(self):
        folder = filedialog.askdirectory(initialdir=self.last_output_folder)
        if folder:
            self.last_output_folder = folder
            os.startfile(folder) if os.name == 'nt' else os.system(f'xdg-open "{folder}"')

    def _check_file_and_pw(self) -> bool:
        if not self.chosen_file:
            messagebox.showwarning("No file", "Please choose a file first.")
            return False
        pw = self.pw_entry.get()
        if not pw:
            messagebox.showwarning("No password", "Please enter a password.")
            return False
        return True


def main():
    root = tk.Tk()
    app = App(root)
    root.mainloop()


if __name__ == "__main__":
    main()

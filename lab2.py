import pandas as pd
import hashlib
import re
from cryptography.fernet import Fernet
import base64

file_path = "Laptop_price.csv"
try:
    df = pd.read_csv(file_path)
    print("Данные успешно загружены")
    print(f"Колонки: {list(df.columns)}")
    print(f"Размер: {df.shape}")
except Exception as e:
    print(f"Ошибка загрузки файла: {e}")
    exit()


def check_csv_injection(df):
    dangerous_chars = ('=', '+', '-', '@')
    injection_found = False

    for col in df.select_dtypes(include=['object']).columns:
        has_injection = df[col].astype(str).apply(
            lambda x: re.match(r'^\s*[' + re.escape(''.join(dangerous_chars)) + ']', x) is not None
        ).any()

        if has_injection:
            print(f"Обнаружены потенциальные CSV-инъекции в столбце {col}!")
            injection_found = True
        else:
            print(f"Столбец {col} безопасен.")

    return injection_found


print("\n" + "=" * 50)
print("Проверка CSV инъекций:")
print("=" * 50)
injection_found = check_csv_injection(df)


def clean_input(value):
    if not isinstance(value, str):
        return value

    sql_keywords = ["SELECT", "DROP", "DELETE", "INSERT", "UPDATE", "ALTER", "UNION"]
    xss_patterns = [r'<script.*?>.*?</script>', r'javascript:', r'onerror=']
    sql_comment_patterns = [r'--.*', r'/\*.*?\*/']

    value_str = str(value)

    for pattern in sql_comment_patterns:
        if re.search(pattern, value_str, re.IGNORECASE):
            return "[BLOCKED]"

    for keyword in sql_keywords:
        pattern = r'\b' + re.escape(keyword) + r'\b'
        if re.search(pattern, value_str, re.IGNORECASE):
            return "[BLOCKED]"

    for pattern in xss_patterns:
        if re.search(pattern, value_str, re.IGNORECASE):
            return "[BLOCKED]"

    return value


print("\n" + "=" * 50)
print("Очистка данных от SQL и XSS угроз:")
print("=" * 50)
for col in df.select_dtypes(include=['object']).columns:
    df[col] = df[col].apply(clean_input)
print("Данные очищены")


def generate_key():
    return Fernet.generate_key()


encryption_key = generate_key()
cipher_suite = Fernet(encryption_key)


def encrypt_ram(value):
    """Шифрует значение RAM с помощью Fernet"""
    if pd.isna(value):
        return value
    try:
        encrypted_value = cipher_suite.encrypt(str(value).encode())
        return encrypted_value.decode('utf-8')
    except Exception as e:
        print(f"Ошибка шифрования: {e}")
        return value


ram_column = None
possible_ram_names = ['ram', 'RAM', 'Ram', 'RAM_Size', 'ram_size', 'Memory', 'memory']
for col in df.columns:
    if any(ram_name in col.lower() for ram_name in ['ram', 'memory']):
        ram_column = col
        break

if ram_column:
    print(f"\nНайден столбец для шифрования: {ram_column}")
    df['Ram_encrypted'] = df[ram_column].apply(encrypt_ram)
    print("Создан столбец с зашифрованной RAM")
else:
    print("\nСтолбец с RAM не найден. Доступные колонки:")
    for col in df.columns:
        print(f"  - {col}")
    print("Создаю демонстрационный столбец для шифрования...")
    df['Demo_RAM'] = [4, 8, 16, 32, 8] * (len(df) // 5 + 1)
    df['Ram_encrypted'] = df['Demo_RAM'].apply(encrypt_ram)
    ram_column = 'Demo_RAM'


def decrypt_ram(encrypted_value):
    if pd.isna(encrypted_value) or encrypted_value == "":
        return encrypted_value
    try:
        decrypted_value = cipher_suite.decrypt(encrypted_value.encode('utf-8'))
        return decrypted_value.decode('utf-8')
    except Exception as e:
        print(f"Ошибка расшифровки: {e}")
        return encrypted_value


print("\n" + "=" * 50)
print("5 расшифрованных значений RAM:")
print("=" * 50)

if 'Ram_encrypted' in df.columns:
    encrypted_samples = df['Ram_encrypted'].dropna().head(5)

    for i, encrypted_val in enumerate(encrypted_samples, 1):
        decrypted_val = decrypt_ram(encrypted_val)
        original_val = df.loc[encrypted_samples.index[i - 1], ram_column] if ram_column in df.columns else "N/A"
        print(
            f"{i}. Исходное: {original_val} -> Зашифрованное: {encrypted_val[:30]}... -> Расшифрованное: {decrypted_val}")
else:
    print("Столбец 'Ram_encrypted' не найден")

if 'Ram_encrypted' in df.columns:
    df['Ram_decrypted'] = df['Ram_encrypted'].apply(decrypt_ram)

print("\n" + "=" * 50)
print("Информация о DataFrame:")
print("=" * 50)
print(f"Колонки: {list(df.columns)}")
print(f"Размер: {df.shape}")
print(f"\nПервые 5 строк:")
print(df.head())

try:
    df.to_csv("processed_laptop_price.csv", index=False)
    print(f"\nОбработанные данные сохранены в 'processed_laptop_price.csv'")
except Exception as e:
    print(f"Ошибка сохранения файла: {e}")

try:
    with open("encryption_key.key", "wb") as key_file:
        key_file.write(encryption_key)
    print(f"Ключ шифрования сохранен в 'encryption_key.key'")
except Exception as e:
    print(f"Ошибка сохранения ключа: {e}")

print("\nПрограмма завершена успешно")
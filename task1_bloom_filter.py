import hashlib
from typing import Dict, List


class BloomFilter:
    def __init__(self, size: int, num_hashes: int):
        if not isinstance(size, int) or size <= 0:
            raise ValueError("size має бути додатним цілим числом")
        if not isinstance(num_hashes, int) or num_hashes <= 0:
            raise ValueError("num_hashes має бути додатним цілим числом")

        self.size = size
        self.num_hashes = num_hashes
        self.bit_array = bytearray((size + 7) // 8)

    @staticmethod
    def _is_valid(item) -> bool:
        """Пароль вважається коректним, якщо це непорожній рядок."""
        return isinstance(item, str) and len(item) > 0

    def _get_hash_positions(self, item: str) -> List[int]:
        """Обчислює num_hashes позицій у бітовому масиві для item."""
        item_bytes = item.encode("utf-8")
        positions = []
        for i in range(self.num_hashes):
            digest = hashlib.sha256(item_bytes + str(i).encode("utf-8")).hexdigest()
            positions.append(int(digest, 16) % self.size)
        return positions

    def _set_bit(self, position: int) -> None:
        byte_index, bit_index = divmod(position, 8)
        self.bit_array[byte_index] |= (1 << bit_index)

    def _get_bit(self, position: int) -> bool:
        byte_index, bit_index = divmod(position, 8)
        return bool(self.bit_array[byte_index] & (1 << bit_index))

    def add(self, item) -> None:
        """Додає елемент до фільтра. Некоректні значення тихо ігноруються."""
        if not self._is_valid(item):
            return
        for position in self._get_hash_positions(item):
            self._set_bit(position)

    def contains(self, item) -> bool:
        """
        Перевіряє, чи елемент, можливо, вже був доданий.
        Некоректні значення завжди вважаються "відсутніми".
        """
        if not self._is_valid(item):
            return False
        return all(self._get_bit(pos) for pos in self._get_hash_positions(item))

    def __contains__(self, item) -> bool:
        return self.contains(item)


def check_password_uniqueness(bloom: BloomFilter, passwords: List[str]) -> Dict[str, str]:
    """
    Перевіряє список нових паролів на унікальність за допомогою фільтра Блума.
    """
    if not isinstance(bloom, BloomFilter):
        raise TypeError("bloom має бути екземпляром BloomFilter")
    if not isinstance(passwords, list):
        raise TypeError("passwords має бути списком рядків")

    results: Dict[str, str] = {}
    for password in passwords:
        if not BloomFilter._is_valid(password):
            results[password] = "некоректне значення"
            continue

        if bloom.contains(password):
            results[password] = "вже використаний"
        else:
            results[password] = "унікальний"
            bloom.add(password)

    return results


if __name__ == "__main__":
    bloom = BloomFilter(size=1000, num_hashes=3)

    existing_passwords = ["password123", "admin123", "qwerty123"]
    for password in existing_passwords:
        bloom.add(password)

    new_passwords_to_check = ["password123", "newpassword", "admin123", "guest"]
    results = check_password_uniqueness(bloom, new_passwords_to_check)

    for password, status in results.items():
        print(f"Пароль '{password}' - {status}.")

    print("\n--- Додаткова перевірка обробки некоректних значень ---")
    edge_cases = ["", None, 123, "  ", "password123"]
    edge_results = check_password_uniqueness(bloom, edge_cases)
    for password, status in edge_results.items():
        print(f"Пароль '{password}' - {status}.")
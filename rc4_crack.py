import itertools
from collections import Counter
import math

#Przygotowanie klucza  na podstawie którego potem robimy deszyfrowanie
def rc4_ksa(key):
    S = list(range(256)) 
    j = 0
    
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) % 256
        S[i], S[j] = S[j], S[i]  # Zamiana miejscami
    
    return S


def rc4_prga(S, data):
    i = j = 0
    result = []
    
    for byte in data:
        i = (i + 1) % 256
        j = (j + S[i]) % 256
        S[i], S[j] = S[j], S[i]
        K = S[(S[i] + S[j]) % 256]  # Losowy bajt ze strumienia
        result.append(byte ^ K)      # XOR
    
    return bytes(result)

#deszyfrowanie tekstu na podstawie klucza wyzej klucz potem automat potem wynik
def rc4_decrypt(key, ciphertext):
    key_bytes = key.encode('ascii')
    S = rc4_ksa(key_bytes)          
    return rc4_prga(S, ciphertext)   # Odszyfrowujemy


#im nizsza entropia tym wieksza szansa ze dobrze odszyfrowane

def calculate_entropy(data):
    if len(data) == 0:
        return 0
    
    counter = Counter(data)  # Zliczamy każdy bajt
    length = len(data)
    
    entropy = 0
    for count in counter.values():
        probability = count / length #prawdopodobienstwo wystopienia znaku
        entropy -= probability * math.log2(probability) #wzor shanona na entropie H = -Σ p(x) * log₂(p(x))
    
    return entropy


def brute_force_rc4(ciphertext_file):
    #proboj wszystkei klucze i wez najlepszy
    
    # wczytaj plik
    with open(ciphertext_file, 'rb') as f:
        ciphertext = f.read()
    
    print(f"[*] Plik: {ciphertext_file} ({len(ciphertext)} bajtów)")
    print(f"[*] Próbuję 26³ = 17,576 kluczy...\n")
    
    results = []
    
    # proboj wsztskie kombinacje 3 liter
    for attempt, key_tuple in enumerate(itertools.product('abcdefghijklmnopqrstuvwxyz', repeat=3)):
        key = ''.join(key_tuple)  # np. "aaa", "aab", "aac"...
        
        plaintext = rc4_decrypt(key, ciphertext)  # Odszyfruj
        entropy = calculate_entropy(plaintext)     # Oblicz entropię
        
        results.append((key, entropy, plaintext))
        
        # Postęp co 1000 kluczy
        if (attempt + 1) % 1000 == 0:
            print(f"[*] {attempt + 1}/17,576 kluczy...")
    
    # Sortuj po entropii (najmniejsza = najlepsza)
    results.sort(key=lambda x: x[1])
    
    # Pokaż top 5
    print(f"\n{'='*60}")
    print("TOP 5 WYNIKÓW (najniższa entropia):")
    print(f"{'='*60}\n")
    
    for i, (key, entropy, plaintext) in enumerate(results[:5], 1):
        print(f"#{i} Klucz: '{key}' | Entropia: {entropy:.4f}")
        print("-" * 60)
        
        try:
            text = plaintext.decode('utf-8', errors='ignore')
            preview = text[:150]
            print(f"{preview}{'...' if len(text) > 150 else ''}\n")
        except:
            print(f"Hex: {plaintext[:30].hex()}\n")
    
    return results[0]  # Zwróć najlepszy wynik


if __name__ == "__main__":
    print("="*60)
    print("RC4 BRUTE FORCE - Łamanie szyfru")
    print("="*60)
    print()
    
    # Atak na crypto.rc4
    try:
        print(">>> ATAK NA crypto.rc4\n")
        best_key, best_entropy, best_plaintext = brute_force_rc4('crypto.rc4')
        
        print(f"\n{'='*60}")
        print(f"ZNALEZIONY KLUCZ: '{best_key}' (entropia: {best_entropy:.4f})")
        print(f"{'='*60}\n")
        
        # Zapisz wynik
        with open('decrypted_crypto.txt', 'wb') as f:
            f.write(best_plaintext)
        print("[+] Zapisano do: decrypted_crypto.txt\n")
        
    except FileNotFoundError:
        print("[!] Brak pliku crypto.rc4\n")
    
    # Atak na crypto2.rc4
    try:
        print("\n>>> ATAK NA crypto2.rc4\n")
        best_key, best_entropy, best_plaintext = brute_force_rc4('crypto2.rc4')
        
        print(f"\n{'='*60}")
        print(f"ZNALEZIONY KLUCZ: '{best_key}' (entropia: {best_entropy:.4f})")
        print(f"{'='*60}\n")
        
        # Zapisz wynik
        with open('decrypted_crypto2.txt', 'wb') as f:
            f.write(best_plaintext)
        print("[+] Zapisano do: decrypted_crypto2.txt")
        
    except FileNotFoundError:
        print("[!] Brak pliku crypto2.rc4")
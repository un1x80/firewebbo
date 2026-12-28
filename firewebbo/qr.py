"""Codice QR (ISO 18004), quanto serve per un indirizzo otpauth://: byte, correzione L, versioni da 1 a 13."""
CORREZIONE = (0, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26)      # byte di correzione per blocco, per versione
BLOCCHI = (0, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4)


def _per(x, y):
    """Prodotto nel campo GF(2^8) del QR."""
    z = 0
    for i in reversed(range(8)):
        z = (z << 1) ^ ((z >> 7) * 0x11D) ^ ((y >> i & 1) * x)
    return z


def _resto(dati, n):
    divisore, radice = [0] * (n - 1) + [1], 1
    for _ in range(n):
        for j in range(n):
            divisore[j] = _per(divisore[j], radice) ^ (divisore[j + 1] if j + 1 < n else 0)
        radice = _per(radice, 2)
    resto = [0] * n
    for b in dati:
        f = b ^ resto.pop(0)
        resto.append(0)
        resto = [r ^ _per(d, f) for r, d in zip(resto, divisore)]
    return resto


def _allineamenti(v):
    if v == 1:
        return []
    n = v // 7 + 2
    passo = (v * 4 + 4 + n * 2 - 3) // (n * 2 - 2) * 2
    return [6] + sorted(v * 4 + 10 - i * passo for i in range(n - 1))


def _spazio(v):
    """Byte totali in un QR di questa versione."""
    moduli = (16 * v + 128) * v + 64
    if v >= 2:
        n = v // 7 + 2
        moduli -= (25 * n - 10) * n - 55
        if v >= 7:
            moduli -= 36
    return moduli // 8


MASCHERE = (lambda x, y: (x + y) % 2, lambda x, y: y % 2, lambda x, y: x % 3, lambda x, y: (x + y) % 3, lambda x, y: (x // 3 + y // 2) % 2,
            lambda x, y: x * y % 2 + x * y % 3, lambda x, y: (x * y % 2 + x * y % 3) % 2, lambda x, y: ((x + y) % 2 + x * y % 3) % 2)


def matrice(testo, maschera=None):
    """Righe di 0 e 1, senza il bordo bianco."""
    dati = testo.encode()
    for v in range(1, 14):
        utili = _spazio(v) - CORREZIONE[v] * BLOCCHI[v]
        lungo = 8 if v < 10 else 16
        if 4 + lungo + len(dati) * 8 <= utili * 8:
            break
    else:
        raise ValueError("testo troppo lungo per il QR")
    bit = f"{4:04b}{len(dati):0{lungo}b}" + "".join(f"{b:08b}" for b in dati)
    bit += "0" * min(4, utili * 8 - len(bit))
    bit += "0" * (-len(bit) % 8)
    parole = [int(bit[i:i + 8], 2) for i in range(0, len(bit), 8)]
    parole += [(0xEC, 0x11)[i % 2] for i in range(utili - len(parole))]
    # Blocchi: i primi possono avere un byte in meno
    nb, nc = BLOCCHI[v], CORREZIONE[v]
    corti, lato, blocchi, k = nb - _spazio(v) % nb, _spazio(v) // nb - nc, [], 0
    for i in range(nb):
        d = parole[k:k + lato + (i >= corti)]
        k += len(d)
        blocchi.append((d, _resto(d, nc)))
    fila = [d[i] for i in range(lato + 1) for d, _ in blocchi if i < len(d)] + [c[i] for i in range(nc) for _, c in blocchi]

    n = v * 4 + 17
    m, fisso = [[0] * n for _ in range(n)], [[False] * n for _ in range(n)]

    def metti(x, y, nero):
        m[y][x], fisso[y][x] = int(bool(nero)), True
    for i in range(n):
        metti(6, i, i % 2 == 0)
        metti(i, 6, i % 2 == 0)
    for cx, cy in ((3, 3), (n - 4, 3), (3, n - 4)):
        for dy in range(-4, 5):
            for dx in range(-4, 5):
                if 0 <= cx + dx < n and 0 <= cy + dy < n:
                    metti(cx + dx, cy + dy, max(abs(dx), abs(dy)) not in (2, 4))
    a = _allineamenti(v)
    for cx in a:
        for cy in a:
            if (cx, cy) not in ((6, 6), (6, n - 7), (n - 7, 6)):
                for dy in range(-2, 3):
                    for dx in range(-2, 3):
                        metti(cx + dx, cy + dy, max(abs(dx), abs(dy)) != 1)

    def formato(q):
        d = 1 << 3 | q                                       # 1: correzione L
        r = d
        for _ in range(10):
            r = (r << 1) ^ ((r >> 9) * 0x537)
        b = (d << 10 | r) ^ 0x5412
        for i in range(15):
            s = b >> i & 1
            metti(*((8, i) if i < 6 else ((8, 7), (8, 8), (7, 8))[i - 6] if i < 9 else (14 - i, 8)), s)
            metti(*((n - 1 - i, 8) if i < 8 else (8, n - 15 + i)), s)
        metti(8, n - 8, 1)
    formato(0)
    if v >= 7:
        r = v
        for _ in range(12):
            r = (r << 1) ^ ((r >> 11) * 0x1F25)
        for i in range(18):
            x, y, s = n - 11 + i % 3, i // 3, (v << 12 | r) >> i & 1
            metti(x, y, s)
            metti(y, x, s)
    # I dati salgono e scendono a colonne di due, da destra
    i = 0
    for destra in range(n - 1, 0, -2):
        destra -= destra <= 6
        for riga in range(n):
            for x in (destra, destra - 1):
                y = n - 1 - riga if (destra + 1) & 2 == 0 else riga
                if not fisso[y][x] and i < len(fila) * 8:
                    m[y][x] = fila[i >> 3] >> (7 - (i & 7)) & 1
                    i += 1

    def con(q):
        formato(q)
        return [[c ^ (not fisso[y][x] and MASCHERE[q](x, y) == 0) for x, c in enumerate(r)] for y, r in enumerate(m)]

    def brutto(t):
        """Quanto è difficile da leggere: file lunghe, quadrati, finti angoli, troppo nero o bianco."""
        punti = 0
        for r in [*t, *zip(*t)]:
            s = "".join(map(str, map(int, r)))
            for pezzo in s.replace("01", "0 1").replace("10", "1 0").split():
                punti += len(pezzo) - 2 if len(pezzo) >= 5 else 0
            largo = "0000" + s + "0000"
            punti += 40 * sum(largo.startswith(p, j) for j in range(len(largo)) for p in ("10111010000", "00001011101"))
        punti += 3 * sum(t[y][x] == t[y][x + 1] == t[y + 1][x] == t[y + 1][x + 1] for y in range(n - 1) for x in range(n - 1))
        return punti + 10 * int(abs(sum(map(sum, t)) * 20 / n / n - 10))
    return con(maschera) if maschera is not None else min(map(con, range(8)), key=brutto)


def tracciato(testo):
    """Il lato, bordo bianco compreso, e il disegno per <path d>."""
    m = matrice(testo)
    return len(m) + 8, "".join(f"M{x + 4} {y + 4}h1v1h-1z" for y, r in enumerate(m) for x, c in enumerate(r) if c)

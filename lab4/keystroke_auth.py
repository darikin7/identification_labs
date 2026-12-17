import csv
import json
import sys
from pathlib import Path

import numpy as np
from pynput import keyboard

PHRASE = "secure login 2026"   # фіксована фраза (без великих літер)
ENROLL_SAMPLES = 10            # скільки еталонних введень при реєстрації
DEFAULT_THRESHOLD = 1.5        # поріг за замовчуванням
MIN_MAD_MS = 10.0              # нижня межа MAD, щоб не ділити на ~0

USERS_FILE = Path("users.json")
ATTEMPTS_FILE = Path("attempts.json")


# збір даних з клавіатури 
def _char_of(key):
    if key == keyboard.Key.space:
        return " "
    vk = getattr(key, "vk", None)
    if sys.platform == "win32" and vk is not None:
        # віртуальний код клавіші не залежить від розкладки (укр/англ)
        if 0x30 <= vk <= 0x39 or 0x41 <= vk <= 0x5A:
            return chr(vk).lower()
        return None
    return getattr(key, "char", None)


def _flush_stdin():
    try:
        import msvcrt  # Windows
        while msvcrt.kbhit():
            msvcrt.getwch()
    except ImportError:
        import termios  # Linux / macOS
        termios.tcflush(sys.stdin, termios.TCIFLUSH)


def capture_sample(now=None):
    import time
    now = now or time.perf_counter
    events = []          
    held = {}            
    bad = {"flag": False}
    enter = {"pressed": False}

    def on_press(key):
        if key == keyboard.Key.enter:
            enter["pressed"] = True           # запис завершимо на відпусканні Enter
            return
        if enter["pressed"]:
            return
        if key in (keyboard.Key.backspace, keyboard.Key.delete):
            bad["flag"] = True
            return
        ch = _char_of(key)
        if ch is None or ch in held:          # службова клавіша / автоповтор
            return
        events.append([ch, now(), None])
        held[ch] = len(events) - 1

    def on_release(key):
        if key == keyboard.Key.enter:
            return False if enter["pressed"] else None
        ch = _char_of(key)
        if ch in held:
            events[held.pop(ch)][2] = now()

    with keyboard.Listener(on_press=on_press, on_release=on_release) as listener:
        listener.join()
    _flush_stdin()

    typed = "".join(e[0] for e in events)
    if bad["flag"] or typed != PHRASE or any(e[2] is None for e in events):
        print(f"  (зчитано: «{typed}», Backspace: {bad['flag']})")
        return None
    return features(events)


def features(events):
    dwell = [(e[2] - e[1]) * 1000 for e in events]
    latency = [(events[i + 1][1] - events[i][1]) * 1000 for i in range(len(events) - 1)]
    return dwell + latency


# шаблон і порівняння 
def build_template(samples):
    X = np.array(samples)
    mean = X.mean(axis=0)
    mad = np.maximum(np.mean(np.abs(X - mean), axis=0), MIN_MAD_MS)
    return {"mean": mean.tolist(), "mad": mad.tolist()}


def distance(vec, tpl):
    x, mean, mad = np.array(vec), np.array(tpl["mean"]), np.array(tpl["mad"])
    return float(np.mean(np.abs(x - mean) / mad))


# файли 
def load(path, default):
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else default


def save(path, data):
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


def ask_sample(label):
    while True:
        print(f"{label}: введіть «{PHRASE}» і натисніть Enter")
        vec = capture_sample()
        if vec is not None:
            return vec
        print("Помилка введення (друкарська помилка або Backspace). Спробуйте ще раз.")


# режими 
def register():
    name = input("Ім'я користувача: ").strip()
    samples = [ask_sample(f"[{i}/{ENROLL_SAMPLES}]") for i in range(1, ENROLL_SAMPLES + 1)]
    users = load(USERS_FILE, {})
    users[name] = build_template(samples)
    save(USERS_FILE, users)
    print(f"Користувача {name} зареєстровано.")


def verify():
    name = input("Ім'я користувача: ").strip()
    users = load(USERS_FILE, {})
    if name not in users:
        print("Такого користувача немає.")
        return
    thr = float(input(f"Поріг [{DEFAULT_THRESHOLD}]: ") or DEFAULT_THRESHOLD)
    d = distance(ask_sample("Перевірка"), users[name])
    ok = d <= thr
    print(f"Відстань = {d:.3f} (поріг {thr})  ->",
          "Доступ дозволено" if ok else "Доступ заборонено")


def collect():
    """Збір тестових спроб: свої (genuine) та чужі (impostor)."""
    name = input("Чий шаблон перевіряємо: ").strip()
    users = load(USERS_FILE, {})
    if name not in users:
        print("Такого користувача немає.")
        return
    kind = input("Хто вводить? 1 - власник (genuine), 2 - інша людина (impostor): ").strip()
    label = "genuine" if kind == "1" else "impostor"
    n = int(input("Скільки спроб: ") or 10)
    attempts = load(ATTEMPTS_FILE, [])
    for i in range(1, n + 1):
        d = distance(ask_sample(f"Спроба {i}/{n} ({label})"), users[name])
        attempts.append({"user": name, "label": label, "distance": d})
        print(f"  відстань = {d:.3f}")
    save(ATTEMPTS_FILE, attempts)


def rates(genuine, impostor, thr):
    frr = sum(d > thr for d in genuine) / len(genuine) * 100
    far = sum(d <= thr for d in impostor) / len(impostor) * 100
    return far, frr


def report():
    name = input("Користувач: ").strip()
    att = [a for a in load(ATTEMPTS_FILE, []) if a["user"] == name]
    genuine = [a["distance"] for a in att if a["label"] == "genuine"]
    impostor = [a["distance"] for a in att if a["label"] == "impostor"]
    if not genuine or not impostor:
        print("Потрібні спроби і власника, і сторонніх (режим collect).")
        return
    thr = float(input(f"Поріг [{DEFAULT_THRESHOLD}]: ") or DEFAULT_THRESHOLD)

    rows = []
    print(f"\n{'№':>3} {'Тип':<9} {'Відстань':>9}  {'Рішення':<10} Результат")
    for i, a in enumerate(att, 1):
        accepted = a["distance"] <= thr
        correct = accepted == (a["label"] == "genuine")
        decision = "дозволено" if accepted else "відмова"
        verdict = "ОК" if correct else ("FRR" if a["label"] == "genuine" else "FAR")
        print(f"{i:>3} {a['label']:<9} {a['distance']:>9.3f}  {decision:<10} {verdict}")
        rows.append([i, a["label"], round(a["distance"], 3), decision, verdict])

    far, frr = rates(genuine, impostor, thr)
    print(f"\nПоріг = {thr}")
    print(f"Спроб власника: {len(genuine)}, сторонніх: {len(impostor)}")
    print(f"FAR = {far:.1f}%   FRR = {frr:.1f}%")

    all_d = sorted(genuine + impostor)
    grid = np.linspace(all_d[0], all_d[-1], 200)
    best = min(grid, key=lambda t: abs(rates(genuine, impostor, t)[0] - rates(genuine, impostor, t)[1]))
    far_e, frr_e = rates(genuine, impostor, best)
    print(f"EER ≈ {(far_e + frr_e) / 2:.1f}% при порозі ≈ {best:.2f}")

    with open("results.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["n", "type", "distance", "decision", "result"])
        w.writerows(rows)
    print("Таблицю збережено у results.csv")


MENU = {"1": ("Реєстрація", register), "2": ("Перевірка", verify),
        "3": ("Збір тестових спроб", collect), "4": ("Звіт FAR/FRR/EER", report)}

if __name__ == "__main__":
    while True:
        print("\n" + "\n".join(f"{k}. {v[0]}" for k, v in MENU.items()) + "\n0. Вихід")
        choice = input("> ").strip()
        if choice == "0":
            break
        if choice in MENU:
            MENU[choice][1]()
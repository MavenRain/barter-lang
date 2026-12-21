# [allow-script]
def height(n):
    return "htZero" if n == 0 else f"(htSucc {height(n - 1)})"


def quote(h, x, y):
    start, end = 1, 3
    opening, minimum = 5, 2
    h = min(max(h, start), end)
    threshold = (end - h) * opening + (h - start) * minimum

    def clears(offer):
        return "inr unit" if offer * (end - start) >= threshold else "inl unit"

    print(f"pair {height(h)} (pair ({clears(x)}) ({clears(y)}))")


quote(0, 4, 5)
quote(1, 5, 6)
quote(2, 3, 4)
quote(3, 2, 1)
quote(4, 0, 2)

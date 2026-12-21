# [allow-script]
def size(n):
    return "sz0" if n == 0 else f"(szS {size(n - 1)})"


def poll(votes):
    used = set()
    counts = {"yes": 0, "no": 0}
    for key, choice in votes:
        if key in used:
            decision = "inr unit"
        else:
            used.add(key)
            counts[choice] += 1
            decision = "inl unit"
        print(f"pair ({decision}) (pair {size(counts['yes'])} {size(counts['no'])})")


poll([("A", "yes"), ("A", "no"), ("B", "yes"), ("B", "yes")])
poll([("B", "no"), ("B", "no"), ("A", "yes")])

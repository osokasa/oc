"""How similar is a candidate name to the brand name? (0-100)

We use the Damerau-Levenshtein distance: the number of single edits
(insert, delete, replace, or swap two neighbour letters) needed to turn one
word into the other. "kapital" -> "kaiptal" is 1 edit (a swap).
"""


def damerau_levenshtein(left, right):
    # table[i][j] = edits needed to turn the first i letters of left into the first j letters of right
    """Number of single edits between two words (swap of neighbours = 1 edit)."""
    table = [[0] * (len(right) + 1) for _ in range(len(left) + 1)]
    for i in range(len(left) + 1):
        table[i][0] = i
    for j in range(len(right) + 1):
        table[0][j] = j

    for i in range(1, len(left) + 1):
        for j in range(1, len(right) + 1):
            cost = 0 if left[i - 1] == right[j - 1] else 1
            table[i][j] = min(
                table[i - 1][j] + 1,         # delete a letter
                table[i][j - 1] + 1,         # insert a letter
                table[i - 1][j - 1] + cost,  # replace a letter
            )
            swapped = i > 1 and j > 1 and left[i - 1] == right[j - 2] and left[i - 2] == right[j - 1]
            if swapped:
                table[i][j] = min(table[i][j], table[i - 2][j - 2] + 1)
    return table[len(left)][len(right)]


def label_similarity(brand_label, candidate_label):
    """100 = identical, 0 = completely different. Only the labels are compared, not the TLD."""
    longest = max(len(brand_label), len(candidate_label))
    if longest == 0:
        return 100
    distance = damerau_levenshtein(brand_label, candidate_label)
    return round(100 * (1 - distance / longest))

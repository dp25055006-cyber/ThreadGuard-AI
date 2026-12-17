from app.ml.predictor import predict_post


TEST_CASES = [
    {
        "expected": "SAFE",
        "text": "The security team recommends enabling two-factor authentication for all users.",
    },
    {
        "expected": "PHISHING",
        "text": "We noticed a problem with your profile. Sign in to complete the required identity check.",
    },
    {
        "expected": "SCAM",
        "text": "Pay a small activation charge and receive a much larger payment shortly afterward.",
    },
    {
        "expected": "SOCIAL_ENGINEERING",
        "text": "Respond immediately because your access could be removed if you ignore this notice.",
    },
    {
        "expected": "IMPERSONATION",
        "text": "Official account support is contacting you regarding a recent security event.",
    },
    {
        "expected": "MALICIOUS_URL",
        "text": "Open http://account-verification.example.xyz/signin to complete the security check.",
    },
    {
        "expected": "GIVEAWAY_SCAM",
        "text": "You have been selected as a winner and can claim a complimentary smartphone.",
    },
    {
        "expected": "INVESTMENT_SCAM",
        "text": "Deposit a small amount into this private program and receive guaranteed profits.",
    },
]


def run_unseen_tests():
    print("\n========================================")
    print("       THREADGUARD UNSEEN TEST")
    print("========================================")

    correct = 0

    for index, test_case in enumerate(TEST_CASES, start=1):

        result = predict_post(
            test_case["text"]
        )

        prediction = result["prediction"]
        confidence = result["confidence"]
        expected = test_case["expected"]

        is_correct = prediction == expected

        if is_correct:
            correct += 1

        status = "PASS" if is_correct else "FAIL"

        print(f"\nTest {index}")
        print(f"Expected   : {expected}")
        print(f"Predicted  : {prediction}")
        print(f"Confidence : {confidence:.2%}")
        print(f"Status     : {status}")

        print(f"Text       : {test_case['text']}")

    accuracy = correct / len(TEST_CASES)

    print("\n========================================")
    print("UNSEEN TEST RESULTS")
    print("========================================")

    print(
        f"\nCorrect: {correct}/{len(TEST_CASES)}"
    )

    print(
        f"Accuracy: {accuracy:.2%}"
    )

    print("\n========================================")


if __name__ == "__main__":
    run_unseen_tests()
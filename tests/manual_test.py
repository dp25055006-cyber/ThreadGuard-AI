from app.analyzer.thread_analyzer import analyze_thread


post = """
URGENT!

This is the Instagram Security Team.

Your account will be suspended.
Verify your account immediately.

Enter your password and OTP now.

https://instagram-security-check.example.com/login
"""


result = analyze_thread(post)


print("\n========================================")
print("          THREADGUARD AI")
print("========================================")

print("\nPOST:")
print(post)

print("----------------------------------------")
print(f"Risk Score : {result['risk_score']}")
print(f"Risk Level : {result['risk_level']}")

print("\n---------- WHY IS THIS RISKY? ----------")

for reason in result["risk_reasons"]:
    print(f"  - {reason}")

print("\n---------- RECOMMENDATION ----------")

print(result["recommendation"])

print("\n---------- TEXT ANALYSIS ----------")

text_result = result["text_analysis"]

print(f"Text Risk : {text_result['risk_score']}")
print(f"Keywords  : {text_result['detected_keywords']}")

print("\n---------- URL ANALYSIS ----------")

for url_result in result["url_analysis"]:

    print(f"\nURL      : {url_result['url']}")
    print(f"Domain   : {url_result['domain']}")
    print(f"URL Risk : {url_result['risk_score']}")

    print("Indicators:")

    for indicator in url_result["indicators"]:
        print(f"  - {indicator}")

print("\n---------- SOCIAL ENGINEERING ----------")

social_result = result["social_engineering_analysis"]

print(f"SE Risk  : {social_result['risk_score']}")
print(f"SE Level : {social_result['risk_level']}")

print(f"Urgency  : {social_result['urgency']}")
print(f"Fear     : {social_result['fear_or_threat']}")
print(f"Authority: {social_result['authority_impersonation']}")
print(f"Credentials: {social_result['credential_requests']}")
print(f"Financial: {social_result['financial_requests']}")
print(f"Rewards  : {social_result['reward_patterns']}")
print(f"CTA      : {social_result['call_to_action']}")

print("\n========================================")
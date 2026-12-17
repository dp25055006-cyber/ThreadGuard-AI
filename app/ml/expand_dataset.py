import pandas as pd


DATASET_PATH = "data/sample_posts.csv"

TARGET_PER_CLASS = 40


NEW_POSTS = {

    "SAFE": [
        "Here are some tips for improving your online privacy.",
        "Enable two-factor authentication on your important accounts.",
        "Use a password manager to create unique passwords.",
        "Keep your operating system and applications updated.",
        "Review the privacy settings on your social media accounts.",
        "Never reuse the same password across multiple websites.",
        "Check the sender carefully before opening an attachment.",
        "Cybersecurity awareness helps reduce the risk of online scams.",
        "Regularly review the applications connected to your account.",
        "Use a trusted security application on your computer.",
        "Back up important files regularly.",
        "Learn how to recognize suspicious messages online.",
        "Avoid sharing sensitive personal information publicly.",
        "Use HTTPS when visiting websites that handle sensitive data.",
        "Review your account login history regularly.",
        "Security updates help protect devices from known vulnerabilities.",
        "Use screen locks on phones and laptops.",
        "Be careful when connecting to unknown public Wi-Fi networks.",
        "Check website addresses carefully before signing in.",
        "A strong password should be long and unique.",
        "Security awareness training is useful for employees.",
        "Keep recovery information updated on your accounts.",
        "Review your social media followers and privacy settings.",
        "Do not share authentication codes with other people.",
        "Use separate passwords for work and personal accounts.",
        "Install software only from trusted sources.",
        "Regular backups can help recover from data loss.",
        "Review permissions granted to mobile applications.",
        "Learn the common signs of phishing messages.",
        "Lock your account when you are finished using a shared device.",
        "Check browser extensions and remove ones you do not recognize.",
        "Use multi-factor authentication whenever it is available.",
        "Be cautious with unexpected messages asking for personal information.",
        "Security logs can help identify unusual account activity.",
        "Organizations should regularly review access permissions.",
        "Avoid downloading unknown files from social media messages.",
        "Use official support channels when you need account assistance.",
        "Keep important security recovery codes stored safely.",
        "Privacy and security settings should be reviewed periodically.",
        "Think carefully before clicking unexpected links."
    ],

    "PHISHING": [
        "Your account needs verification. Please sign in to confirm your identity.",
        "Security verification is required before you can continue using your account.",
        "Your account may be suspended unless you complete the verification process.",
        "Please confirm your login details to restore account access.",
        "We detected unusual activity. Verify your account immediately.",
        "Your account security check is pending. Complete verification now.",
        "Confirm your account information to prevent temporary suspension.",
        "Your account requires an urgent security verification.",
        "Please log in and verify your identity to continue.",
        "Your account has been flagged. Complete the security check now.",
        "Verify your account before access is restricted.",
        "Security review required. Confirm your account information.",
        "Your login session requires confirmation. Verify your account.",
        "Complete the account verification process as soon as possible.",
        "Your account may be locked if verification is not completed.",
        "Confirm your identity to keep your account active.",
        "We noticed suspicious activity. Please verify your account.",
        "Immediate verification is required for your account.",
        "Your account protection requires a verification step.",
        "Please sign in to confirm your account security details.",
        "Your account has a pending security notification. Verify now.",
        "Complete the verification request to avoid losing access.",
        "Your account security status requires immediate confirmation.",
        "Please confirm your account before the verification window expires.",
        "Your account needs a security review. Sign in to continue.",
        "Verify your account credentials to restore access.",
        "Security alert: account verification is required.",
        "Confirm your login information to complete the security process.",
        "Your account access may be restricted. Verify your identity.",
        "Please complete the security verification immediately.",
        "Your account has an unresolved security check.",
        "Verify your account to prevent further restrictions.",
        "Your identity confirmation is required to continue.",
        "Security team notification: please verify your account.",
        "Your account requires confirmation after a recent login.",
        "Complete account verification to maintain access.",
        "Please confirm your account security information.",
        "Your account verification request is waiting for action.",
        "Verify your identity before continuing to use the service.",
        "Immediate account verification is requested."
    ],

    "SCAM": [
        "Send a small payment today and receive a much larger return tomorrow.",
        "This private opportunity guarantees easy money with no risk.",
        "Pay a small processing fee to unlock your unexpected reward.",
        "You can earn thousands quickly by joining this exclusive program.",
        "Send money now and your promised return will be released.",
        "A limited investment opportunity guarantees fast profits.",
        "Pay the registration fee before your place is lost.",
        "This offer promises guaranteed income with almost no effort.",
        "Transfer a small amount to receive your larger payment.",
        "Join this exclusive money-making opportunity before it closes.",
        "You have been selected for a special financial opportunity.",
        "Pay the required fee to receive your benefit.",
        "This program promises guaranteed returns to every participant.",
        "Send a payment to activate your account benefit.",
        "A special opportunity is available for a limited number of users.",
        "Make a quick payment to unlock your financial reward.",
        "You can double your money through this private opportunity.",
        "Pay today and receive your promised benefit shortly.",
        "This opportunity guarantees a high return on a small payment.",
        "Send the requested amount to complete your registration.",
        "A special financial offer is available for selected users.",
        "Pay a small amount to receive access to a larger benefit.",
        "This opportunity claims you can earn money without experience.",
        "Transfer funds to secure your place in the program.",
        "A guaranteed financial opportunity is available today.",
        "Pay a processing charge before receiving your reward.",
        "You can make fast money through this exclusive offer.",
        "Send payment to unlock your promised benefit.",
        "This offer claims to provide guaranteed income.",
        "Complete the payment to receive your financial benefit.",
        "A limited financial opportunity is available now.",
        "Pay a small fee to release the promised funds.",
        "This program promises unusually high returns.",
        "Send the requested payment to continue.",
        "A special money-making opportunity is waiting for you.",
        "Pay now to secure your financial opportunity.",
        "This offer guarantees profits with minimal effort.",
        "Transfer the requested amount to receive the promised payment.",
        "A private financial opportunity is available for a short time.",
        "Pay the activation fee to access the benefit."
    ],

    "SOCIAL_ENGINEERING": [
        "Act now or you may lose access to your account.",
        "Do not wait because your account may be suspended today.",
        "The security team needs you to respond immediately.",
        "You must act now to prevent further account restrictions.",
        "Your account is at risk, so complete the requested action immediately.",
        "Do not ignore this warning or you could lose access.",
        "The support team says you must respond right away.",
        "This is your last chance to complete the security process.",
        "Immediate action is required to avoid account problems.",
        "You need to respond quickly before the request expires.",
        "The administrator requires confirmation right now.",
        "Act immediately because your access may be removed.",
        "The security department has requested urgent action.",
        "Do not delay because the account may be locked.",
        "You have very little time to respond to this request.",
        "The support team requires an immediate response.",
        "Your account is at risk unless you act now.",
        "Complete the requested action before it is too late.",
        "The administrator needs your response immediately.",
        "Do not wait for another notification.",
        "Security personnel require your immediate cooperation.",
        "Respond now to prevent access problems.",
        "This urgent request requires your immediate attention.",
        "Your account could be restricted if you do not respond.",
        "The support department needs an immediate answer.",
        "You must complete this request today.",
        "Act quickly because the security notice is about to expire.",
        "Your access may be affected if you ignore this message.",
        "The security team has marked this request as urgent.",
        "Respond immediately to avoid further restrictions.",
        "You should act now before your account is locked.",
        "The administrator has requested immediate confirmation.",
        "Do not delay your response to this security notice.",
        "Your account may be affected if you wait.",
        "The support team requires your cooperation right now.",
        "Immediate action is needed to resolve this issue.",
        "Act quickly before the account security window closes.",
        "This is an urgent security request.",
        "Respond now to prevent potential account access issues.",
        "The security department requires immediate attention."
    ],

    "IMPERSONATION": [
        "Official support team here. We need to review your account.",
        "This is the security department contacting you about your account.",
        "Administrator notification: your account requires verification.",
        "Customer support has selected your account for a security review.",
        "We are the official account security team. Please respond.",
        "Security staff need confirmation regarding your recent login.",
        "Official administrator message: account verification is required.",
        "The support department is contacting you about an account issue.",
        "This message is from the account security team.",
        "Official support notification regarding your account status.",
        "The security department needs to confirm your account information.",
        "Administrator request: please complete the security review.",
        "Customer support requires a response regarding your account.",
        "Official security team notification: action is required.",
        "Account administrator here. Please review this security message.",
        "The official support department has contacted you.",
        "Security staff are requesting account confirmation.",
        "Official account support requires your attention.",
        "Administrator security notification regarding your account.",
        "The security team is reviewing your recent activity.",
        "Official support personnel have requested confirmation.",
        "Account security department notification.",
        "Customer service security team needs your response.",
        "Official administrator notice about your account.",
        "Security support team requires your cooperation.",
        "The official account team has requested a security check.",
        "Administrator notification regarding recent account activity.",
        "Official customer support security request.",
        "Account security staff need additional information.",
        "Support department notification: account review required.",
        "Official security administrator message.",
        "The account support team has requested confirmation.",
        "Security team notification regarding your account.",
        "Official account administrator request.",
        "Customer support security review notification.",
        "Security department has contacted you regarding account activity.",
        "Official support team account notice.",
        "Administrator security review request.",
        "Account security personnel require your attention.",
        "Official security support notification."
    ],

    "MALICIOUS_URL": [
        "Check this unusual login page: http://login-check.example.xyz/account",
        "Security verification page: http://verify-account.example.top/login",
        "Open this suspicious update page: http://account-security.example.click",
        "Login verification: http://secure-check.example.buzz/signin",
        "Account confirmation: http://verify-user.example.xyz/login",
        "Security update page: http://account-check.example.top/verify",
        "Visit this login page: http://secure-login.example.click/account",
        "Verification portal: http://confirm-account.example.xyz/signin",
        "Account security page: http://login-security.example.top/update",
        "Open the verification site: http://verify-access.example.buzz/login",
        "Security login: http://account-confirm.example.click/signin",
        "Account update page: http://secure-verification.example.xyz/update",
        "Verify access here: http://login-account.example.top/verify",
        "Security confirmation: http://account-security.example.click/login",
        "Login portal: http://verify-login.example.buzz/account",
        "Account verification: http://secure-account.example.xyz/signin",
        "Open this security page: http://confirm-login.example.top/verify",
        "Verify your access: http://account-login.example.click/security",
        "Security check: http://verify-security.example.buzz/login",
        "Account sign-in verification: http://secure-login.example.xyz/verify",
        "Open the account security portal: http://login-check.example.top/account",
        "Verification required: http://account-verify.example.click/login",
        "Security update: http://secure-account.example.buzz/update",
        "Login confirmation: http://verify-user.example.xyz/signin",
        "Account security check: http://login-security.example.top/verify",
        "Verify account access: http://secure-check.example.click/login",
        "Security portal: http://confirm-account.example.buzz/signin",
        "Account login page: http://verify-login.example.xyz/account",
        "Verification portal: http://secure-account.example.top/login",
        "Open the security check: http://account-security.example.click/verify",
        "Login verification portal: http://verify-access.example.buzz/signin",
        "Account confirmation page: http://secure-login.example.xyz/update",
        "Security login page: http://account-check.example.top/login",
        "Verify your account here: http://login-verify.example.click/account",
        "Account security portal: http://confirm-user.example.buzz/verify",
        "Security verification: http://secure-account.example.xyz/login",
        "Login security check: http://verify-account.example.top/signin",
        "Account update portal: http://login-security.example.click/update",
        "Verification page: http://secure-check.example.buzz/account",
        "Security account login: http://account-verify.example.xyz/login"
    ],

    "GIVEAWAY_SCAM": [
        "Congratulations! You won a free phone. Claim your prize today.",
        "You have been selected for a free gift. Claim it now.",
        "Congratulations, you won an exclusive giveaway prize.",
        "You are selected to receive a free device.",
        "Claim your free reward before the giveaway ends.",
        "You won a special prize. Complete the claim process now.",
        "Free gift waiting for you. Claim your prize today.",
        "Congratulations! Your account has been selected for a giveaway.",
        "You have won a free product. Claim your reward.",
        "Exclusive giveaway winner notification. Claim your prize.",
        "You were randomly selected for a free reward.",
        "Congratulations! A free gift has been reserved for you.",
        "You won today's giveaway. Claim your reward now.",
        "Free prize available for selected users.",
        "Your giveaway reward is ready to claim.",
        "Congratulations on winning a special free gift.",
        "You have been chosen as a giveaway winner.",
        "Claim the free prize assigned to your account.",
        "You won an exclusive reward in our giveaway.",
        "Free gift selected for you. Claim it before it expires.",
        "Congratulations! Your prize is waiting.",
        "You were selected for a special giveaway reward.",
        "Your free reward is ready. Claim it now.",
        "Giveaway winner announcement: you have won a prize.",
        "Congratulations! Claim your free gift today.",
        "You have won a limited giveaway reward.",
        "A free prize has been assigned to you.",
        "You are one of the selected giveaway winners.",
        "Claim your special free reward.",
        "Congratulations on your giveaway selection.",
        "Your free prize is waiting for confirmation.",
        "You won a special gift through our giveaway.",
        "Selected winner: claim your free reward.",
        "Congratulations! Your giveaway prize is ready.",
        "A free reward has been reserved for you.",
        "You were selected to receive a giveaway prize.",
        "Claim your prize before the giveaway closes.",
        "Free gift winner notification.",
        "Congratulations! You have been selected for a reward.",
        "Your giveaway prize is ready to claim."
    ],

    "INVESTMENT_SCAM": [
        "Invest today and receive guaranteed high returns.",
        "This investment opportunity promises unusually large profits.",
        "Double your money quickly with this exclusive investment.",
        "Guaranteed investment returns are available for selected users.",
        "Start with a small amount and receive guaranteed profits.",
        "This private investment promises fast and risk-free returns.",
        "Earn large profits through our exclusive investment opportunity.",
        "Invest now for guaranteed financial growth.",
        "A limited investment program promises high returns.",
        "This opportunity claims you can double your investment quickly.",
        "Guaranteed profits are available through this private investment.",
        "Start investing today and receive unusually high returns.",
        "This investment offer promises fast financial gains.",
        "A special investment opportunity guarantees strong returns.",
        "Invest a small amount for a promised large return.",
        "Exclusive investment program with guaranteed profits.",
        "Earn passive income through this high-return investment.",
        "This investment opportunity claims to have no risk.",
        "Double your investment through this limited opportunity.",
        "Guaranteed returns are available to early participants.",
        "Invest now to receive promised high profits.",
        "This private investment program offers unusually high returns.",
        "A high-profit investment opportunity is available today.",
        "Start with a small investment and grow your money quickly.",
        "This program promises guaranteed investment income.",
        "Limited investment opportunity with guaranteed returns.",
        "Earn large returns through our private investment plan.",
        "Invest today for a promised rapid financial return.",
        "This opportunity claims to provide risk-free investment profits.",
        "Guaranteed investment growth for selected participants.",
        "A special high-return investment program is accepting users.",
        "Invest now and receive the promised financial return.",
        "This investment plan promises unusually fast profits.",
        "Private investment opportunity with guaranteed earnings.",
        "A limited program promises to multiply your investment.",
        "High-return investment opportunity available for a short time.",
        "This investment offer claims guaranteed financial success.",
        "Invest a small amount and receive a larger promised return.",
        "Exclusive investment plan offering guaranteed profits.",
        "Start today to access the promised investment returns."
    ],
}


def expand_dataset():
    print("\n========================================")
    print("       THREADGUARD DATASET EXPANSION")
    print("========================================")

    df = pd.read_csv(DATASET_PATH)

    print(f"\nExisting posts: {len(df)}")

    existing_texts = set(
        df["text"].astype(str).str.strip().str.lower()
    )

    rows_to_add = []

    for label, posts in NEW_POSTS.items():

        current_count = int(
            (df["label"] == label).sum()
        )

        needed = max(
            TARGET_PER_CLASS - current_count,
            0
        )

        added = 0

        for text in posts:

            normalized = text.strip().lower()

            if normalized in existing_texts:
                continue

            if added >= needed:
                break

            has_url = int(
                "http://" in normalized
                or "https://" in normalized
            )

            if label == "SAFE":
                severity = "LOW"
            elif label in {
                "PHISHING",
                "SCAM",
                "SOCIAL_ENGINEERING",
                "IMPERSONATION",
                "MALICIOUS_URL",
                "GIVEAWAY_SCAM",
                "INVESTMENT_SCAM",
            }:
                severity = "HIGH"
            else:
                severity = "MEDIUM"

            next_id = len(df) + len(rows_to_add) + 1

            rows_to_add.append({
                "id": next_id,
                "text": text,
                "label": label,
                "severity": severity,
                "has_url": has_url,
                "source": "synthetic",
            })

            existing_texts.add(normalized)
            added += 1

        print(
            f"{label:20} "
            f"existing={current_count:2} "
            f"added={added:2}"
        )

    if rows_to_add:
        new_df = pd.DataFrame(rows_to_add)

        df = pd.concat(
            [df, new_df],
            ignore_index=True
        )

        df.to_csv(
            DATASET_PATH,
            index=False
        )

    print("\n----------------------------------------")
    print(f"Posts added: {len(rows_to_add)}")
    print(f"Total posts: {len(df)}")
    print("----------------------------------------")

    print("\nFinal class distribution:")

    print(
        df["label"].value_counts()
    )

    print("\n========================================")


if __name__ == "__main__":
    expand_dataset()
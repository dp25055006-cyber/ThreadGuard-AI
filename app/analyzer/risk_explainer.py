def generate_advanced_explanations(
    attack_types: list,
    severity: str,
    confidence: str,
    correlation: dict,
) -> list:
    """Generate explanations for advanced detection results."""

    reasons = []

    if attack_types:
        reasons.append(
            "Detected attack types: "
            + ", ".join(attack_types)
            + "."
        )

    if severity:
        reasons.append(
            f"Threat severity classified as {severity}."
        )

    if confidence:
        reasons.append(
            f"Detection confidence is {confidence}."
        )

    if correlation.get("correlation_level") == "STRONG":
        reasons.append(
            "Multiple independent security signals "
            "strongly agree on the detected threat."
        )

    elif correlation.get("correlation_level") == "MODERATE":
        reasons.append(
            "Multiple security signals support "
            "the detected threat."
        )

    return reasons

def generate_risk_reasons(
    text_result: dict,
    url_results: list,
    social_result: dict
) -> list:

    reasons = []

    keywords = text_result.get("detected_keywords", [])

    if keywords:
        reasons.append(
            "The post contains suspicious security-related keywords: "
            + ", ".join(keywords)
            + "."
    )
    phishing_patterns = text_result.get(
        "phishing_patterns",
        []
    )

    if "account_verification" in phishing_patterns:
        reasons.append(
            "The post asks the user to verify or confirm an account, "
            "which is a common phishing technique."
        )

    if "credential_request" in phishing_patterns:
        reasons.append(
            "The post requests account credentials such as a password "
            "or username."
        )

    if "security_alert" in phishing_patterns:
        reasons.append(
            "The post uses security-alert language that may be intended "
            "to make the user act without verifying the source."
        )

    if "account_threat" in phishing_patterns:
        reasons.append(
            "The post threatens account suspension, locking, or closure "
            "to pressure the user into taking action."
        )

    if "payment_verification" in phishing_patterns:
        reasons.append(
            "The post asks the user to verify payment or billing information."
        )

    if "otp_request" in phishing_patterns:
        reasons.append(
            "The post requests an OTP or verification code, "
            "which is sensitive authentication information."
        )
        
    for url_result in url_results:

        indicators = url_result.get("indicators", [])

        for indicator in indicators:

            if "impersonation" in indicator.lower():
                reasons.append(
                    "The URL appears to impersonate a legitimate brand."
                )

            elif "shortener" in indicator.lower():
                reasons.append(
                    "The URL uses a link-shortening service, "
                    "which hides the final destination."
                )

            elif "ip address" in indicator.lower():
                reasons.append(
                    "The URL uses an IP address instead of a normal domain."
                )

            elif "punycode" in indicator.lower():
                reasons.append(
                    "The URL contains Punycode, which can be used "
                    "to disguise domain names."
                )

            elif "non-standard port" in indicator.lower():
                reasons.append(
                    "The URL uses a non-standard network port."
                )

            elif "suspicious url keywords" in indicator.lower():
                reasons.append(
                    "The URL contains suspicious login, verification, "
                    "or security-related words."
                )

            elif "https" in indicator.lower():
                reasons.append(
                    "The URL does not use HTTPS."
                )

            elif "obfuscation" in indicator.lower():
                reasons.append(
                    "The URL contains characteristics associated "
                    "with URL obfuscation."
                )
    # Advanced URL detection signals

    for result in url_results:

        indicators = result.get(
            "indicators",
            []
        )

        for indicator in indicators:

            if indicator == "domain_uses_idn_or_punycode":
                reasons.append(
                    "The URL uses an IDN or punycode domain, "
                    "which can be used to create lookalike domains."
                )

            elif indicator == "domain_contains_non_ascii_characters":
                reasons.append(
                    "The domain contains non-ASCII characters, "
                    "which may indicate a lookalike domain."
                )

            elif indicator.startswith(
                "suspicious_tld:"
            ):
                tld = indicator.split(
                    ":",
                    1
                )[1]

                reasons.append(
                    f"The URL uses the suspicious "
                    f"top-level domain {tld}."
                )

            elif indicator == "known_url_shortener":
                reasons.append(
                    "The URL uses a known URL-shortening "
                    "service, which can hide the final destination."
                )

            elif indicator.startswith(
                "brand_domain_mismatch:"
            ):
                brand = indicator.split(
                    ":",
                    1
                )[1]

                reasons.append(
                    f"The post mentions {brand.title()}, "
                    "but the URL uses an unrelated domain."
                )
    urgency_patterns = social_result.get(
        "urgency",
        []
    )

    if urgency_patterns:
        reasons.append(
            "The post creates urgency or pressure to act quickly "
            "using phrases such as: "
            + ", ".join(urgency_patterns)
            + "."
        )

    if social_result.get("fear_or_threat"):
        reasons.append(
            "The post uses fear or threats to influence the user."
        )

    authority_patterns = social_result.get(
        "authority_impersonation",
        []
    )

    if authority_patterns:
        reasons.append(
            "The post uses authority or official-support language "
            "that may be attempting to appear legitimate: "
            + ", ".join(authority_patterns)
            + "."
        )

    credential_patterns = social_result.get(
        "credential_requests",
        []
    )

    if credential_patterns:
        reasons.append(
            "The post requests sensitive credentials or authentication "
            "information: "
            + ", ".join(credential_patterns)
            + "."
    )

    if social_result.get("financial_requests"):
        reasons.append(
            "The post contains a request involving money "
            "or financial information."
        )

    if social_result.get("reward_patterns"):
        reasons.append(
            "The post uses prize, giveaway, or reward language."
        )

    if social_result.get("call_to_action"):
        reasons.append(
            "The post contains a strong call to action."
        )

    return list(dict.fromkeys(reasons))


def generate_recommendation(
    risk_level: str,
    reasons: list
) -> str:

    if risk_level == "HIGH":
        return (
            "Do not click links or provide credentials, "
            "financial information, OTPs, or other sensitive data. "
            "Verify the claim through the organization's official channel."
        )

    elif risk_level == "MEDIUM":
        return (
            "Exercise caution. Avoid entering sensitive information "
            "and verify the source before interacting with the post."
        )

    return (
        "No major security indicators were detected. "
        "Continue to use normal security precautions."
    )
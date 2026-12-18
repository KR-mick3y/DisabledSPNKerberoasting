# Disabled Account Kerberoasting

**A New Kerberos Attack Vector in Microsoft Active Directory**

Disabled Account Kerberoasting is a Kerberos attack technique that allows an attacker to request service tickets for disabled Active Directory accounts with registered Service Principal Names (SPNs), bypassing the account-disabled validation normally enforced during the TGS-REQ process.

This research demonstrates an inconsistency in the Kerberos authentication process between AS-REQ and TGS-REQ, allowing attackers to obtain password-crackable ticket material from disabled service accounts.

## Background

In Kerberos authentication, two important request types are involved:

- **AS-REQ (Authentication Service Request):** Used to obtain a Ticket Granting Ticket (TGT) from the Key Distribution Center (KDC).
- **TGS-REQ (Ticket Granting Service Request):** Used to request service tickets for specific services using an existing TGT.

In Microsoft Active Directory, service ticket requests for disabled accounts are normally rejected. When an attacker attempts to request a service ticket for a disabled account through TGS-REQ, the KDC returns:

```text
STATUS_ACCOUNT_DISABLED (0xC0000072)
```

This behavior is intended to prevent Kerberoasting attacks against disabled service accounts.

However, there is an interesting detail in the Kerberos protocol implementation.

A TGT is essentially a Kerberos ticket issued for the `krbtgt` service. In Active Directory, the `krbtgt` account is disabled by default and has the `kadmin/changepw` SPN registered.

Therefore, the AS-REQ processing path must allow requests for `krbtgt` even though its account is disabled.

## Root Cause

While reverse-engineering the Kerberos-related Windows DLLs, I discovered an inconsistency in the account-disabled validation logic.

The TGS-REQ processing path explicitly checks whether the target account is disabled and rejects the request with `STATUS_ACCOUNT_DISABLED`.

However, the equivalent validation logic is missing from the AS-REQ processing path.

The reason appears to be related to the special handling required for the `krbtgt` account.

Ideally, the implementation should allow this exception exclusively for `krbtgt`. However, the AS-REQ processing path does not properly restrict the exception to that specific account.

As a result, requests targeting other disabled accounts are also accepted.

This creates an opportunity to request Kerberos ticket material for disabled service accounts directly through AS-REQ.

### The Difference

| Request Type | Disabled Account Validation | Result |
|---|---|---|
| TGS-REQ | Enforced | Rejected with `STATUS_ACCOUNT_DISABLED` |
| AS-REQ | Missing in the relevant processing path | Ticket can be issued for a disabled target account |

## Attack Scenario

The attack works as follows:

1. Identify disabled Active Directory user accounts that have registered SPNs.
2. Select a target disabled service account.
3. Construct an AS-REQ with the target account specified as the requested service principal.
4. Send the request to the Domain Controller.
5. Obtain an AS-REP containing ticket material encrypted with the target account's secret key.
6. Perform offline password cracking against the extracted ticket material.

Unlike conventional Kerberoasting, this technique does not rely on the standard TGS-REQ workflow to obtain the target service ticket.

### Why Does This Matter?

At first glance, obtaining a password hash from a disabled account might not seem particularly useful.

After all, the account is disabled and cannot be used for normal authentication.

However, this does not eliminate the security impact.

In real-world environments, password reuse is still a common problem. If an attacker successfully cracks the password of a disabled service account, the recovered password may also work against other active accounts.

Consequently, a disabled account can still become a valuable source of credential material for further attacks.

## Proof of Concept

This repository includes a Python proof of concept:

`disabledAccKerb.py`

The tool provides two primary functions:

- Enumerate disabled Active Directory user accounts that have registered SPNs.
- Request ticket material for a specified disabled account through the AS-REQ path.

### Features

- Enumerate disabled accounts with registered SPNs through LDAP.
- Exclude computer accounts and the `krbtgt` account from enumeration.
- Request ticket material for a specified target account.
- Extract ticket ciphertext and generate a `$krb5tgs$23$`-formatted hash.
- Support NTLM hash-based authentication.
- Support LDAP and LDAPS connections.
- Include Kerberos credential cache authentication support.

### Requirements

- Python 3
- Impacket

Install the required dependency:

```bash
pip install impacket
```

### Usage

**1. Enumerate disabled accounts with SPNs**

```bash
python3 disabledAccKerb.py \
    -d contoso.com \
    -u Administrator \
    -p 'Password123!' \
    -dc-ip 192.168.1.100
```

The tool queries Active Directory for disabled user accounts with registered SPNs and displays information including:

- ServicePrincipalName
- Account name
- Group membership
- Password last set
- Last logon
- Delegation settings

**2. Request ticket material for a specific disabled account**

```bash
python3 disabledAccKerb.py \
    -d contoso.com \
    -u Administrator \
    -p 'Password123!' \
    -dc-ip 192.168.1.100 \
    --request-user mick3y
```

The `--request-user` argument specifies the target account's `sAMAccountName`.

The tool sends an AS-REQ targeting the specified account and extracts the encrypted ticket material.

**3. Authenticate using an NTLM hash**

```bash
python3 disabledAccKerb.py \
    -d contoso.com \
    -u Administrator \
    -hashes :NT_HASH_HERE \
    -dc-ip 192.168.1.100 \
    --request-user mick3y
```

**4. Use LDAPS**

Add the `-ssl` option when LDAP over SSL is required:

```bash
python3 disabledAccKerb.py \
    -d contoso.com \
    -u Administrator \
    -p 'Password123!' \
    -dc-ip 192.168.1.100 \
    -ssl
```

The PoC currently formats extracted ciphertext using the `$krb5tgs$23$` format. Verify the negotiated encryption type when performing offline password auditing.

## Defense

The first step in mitigating this attack is identifying disabled accounts that still have registered SPNs.

The following PowerShell command can help identify these accounts:

```powershell
Get-ADUser -Filter {
    Enabled -eq $False -and ServicePrincipalName -like "*"
} -Properties ServicePrincipalName |
    Select-Object SamAccountName, DistinguishedName, ServicePrincipalName
```

After identifying the affected accounts:

1. Review disabled accounts that still have registered SPNs.
2. Remove unnecessary SPNs from retired or unused service accounts.
3. Rotate passwords associated with affected service accounts.
4. Ensure service account passwords are unique and are not reused by active accounts.

The key takeaway is that disabling an account alone should not be considered sufficient protection against credential exposure.

## Research & Presentation

I discovered this vulnerability in the summer of 2025 through personal research conducted after work.

I subsequently presented this research at **DefCamp 2025** under the presentation title:

**"New Kerberos Attack Vector: Disabled SPN Kerberoasting"**

The presentation covers the Kerberos authentication flow, the underlying implementation behavior, reverse-engineering findings, the attack demonstration, and defensive recommendations.

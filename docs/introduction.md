# What Signari is

## Introduction

Ada signs in to Acme's wiki, chat application and private network. With three
separate accounts, she has three passwords to remember. When she leaves Acme,
someone has to close all three accounts.

An "identity provider" is a service that checks who someone is for other
applications. Signari is an identity provider you run yourself. When Ada opens
the wiki, it sends her to Signari to sign in. The wiki checks Signari's answer
before showing Ada her pages.

[Try a sign-in on your computer](first-application.md) with a sample
application, or [install Signari on a server](installation.md) for your team.

## What Signari does

Signari keeps the people of your organisation, their groups and how they sign in.
When an application asks "who is this?", Signari answers in a form the
application can check for itself.

In practice, Signari:

- shows the sign-in page, and checks a password, a passkey or a code from an
  authenticator app;
- signs people in once for every application, which is called "single sign-on";
- tells each application who signed in, and which groups they belong to;
- refuses a person from the next request after an administrator deactivates
  them, and tells the applications that listen. An application's own session, or
  an access token it checks itself, lasts until it ends or expires. For an
  access token, that is five minutes by default;
- creates and removes accounts in other applications as people join and leave;
- keeps a record of who did what, linked so that an edit afterwards shows.

You can manage it from a web console, or from the `signari` command line. Other
programs can manage it too, through its Admin API: a set of web addresses they can
call.

## What Signari does not do

Signari is not a hosted service. You run it on your own server, and you are
responsible for that server, its database and its backups.

Signari decides who a person is and what they may reach. It does not store your
applications' own data, and it does not replace the permissions inside each
application. The wiki still decides who may edit which page.

> [!NOTE]
> The OpenID Foundation lists [six OpenID Connect profiles for Signari v0.5.1](https://openid.net/certification/certified-openid-connect-implementations/)
> covering sign-in, configuration and sign-out. The
> [Financial-grade API (FAPI) 2.0 record](https://openid.net/certification/certified-fapi-2-0-op-security-profile-final-message-signing-final/)
> covers four profiles for Signari v0.3.0. The
> [OpenID4VCI 1.0 with HAIP 1.0 issuer record](https://openid.net/certification/certified-oid4vci-haip-final/)
> covers Signari 2026.12.31 (25d07cd7) when the wallet asks for a credential.
> The credential is a [JSON Web Token (JWT)](glossary.md#jwt) in the
> [Selective Disclosure JWT (SD-JWT)](glossary.md#sd-jwt) format.
> You can
> [check what each profile covers](https://signari.dev/certifications).
> Signari has not had an independent audit. Read the maintainer's
> [security review](security-review-asvs.md) before deploying it.

## What Signari speaks

Applications and devices talk to an identity provider in a few standard
languages, called "protocols". Signari speaks these:

| Protocol | In plain words |
|---|---|
| OpenID Connect (OIDC) and OAuth 2.0 | How most modern web and mobile applications sign people in and call APIs |
| SAML 2.0 (Security Assertion Markup Language) | An older, widely used way for business software to sign people in |
| WS-Federation | An older Microsoft way of signing in, kept for applications not yet moved off it |
| LDAP (Lightweight Directory Access Protocol) | How older software checks a username and password against a company directory |
| RADIUS (Remote Authentication Dial-In User Service) | How VPNs, wifi and network equipment check who may connect |
| SCIM (System for Cross-domain Identity Management) | How accounts are created and removed in other applications automatically |
| Kerberos | How people whose computers are signed in to a Windows domain sign in to web applications without a password |

It also speaks several newer standards, for digital credentials, federations of
organisations and sharing security events. [Which protocol do I
need?](protocols-explained.md) explains each one, and tells you which to choose
for each kind of application.

## What you need

For the [local tutorial](first-application.md), you need Git, Docker with
Compose, and a terminal. Docker starts PostgreSQL, the database that holds your
accounts and settings. You can try the example without a domain name.

For a [server installation](installation.md), plan for:

- a Linux server and PostgreSQL 16 or later,
- a sign-in address such as `https://login.example.com`,
- a Transport Layer Security (TLS) certificate for that address, on Signari or
  the proxy in front of it.

The certificate lets a browser check which service it reached. TLS protects
the connection while the person enters a password.

## Next steps

- [Install Signari](installation.md) on a server.
- [Sign in to your first application](first-application.md) on your own
  computer.
- [Learn how Signari works](how-signari-works.md): the handful of ideas the rest
  of these pages build on.
- [Look up a word](glossary.md) you have not met before.

# Security policy

## Scope

RVI is a **local, single-user** application. The supported profile is Docker Compose on a
machine you control, with every service bound to loopback except the nginx edge on
`127.0.0.1:8080`. There is no multi-user mode, no accounts, and no remote administration.

## What leaves your machine

- The screenshot or claim text you submit is sent to the AI provider **you** configure in
  AI settings (e.g. OpenRouter), because that is how the analysis works. Keys for that
  provider live in a local 

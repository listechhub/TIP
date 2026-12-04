# RiskRadar DNS backend (integrated into TIP)

This directory contains the FastAPI backend and passive DNS discovery/validation engine used by the Threat Intelligence Platform.

- API entry point: `main.py`
- DNS engine: `app/inspection_engine/passive/dns/`
- Dependencies: `requirements.txt`
- Render deployment: repository-root `render.yaml`

The public TIP browser client calls the existing Cloudflare Worker. The Worker forwards authenticated DNS inspection requests to this API; the API token must remain in Render and Cloudflare secrets, never in browser code.

The DNS health score is separate from the platform's overall indicator risk score. DNS inspection is passive and intended for domains the operator is authorized to assess.

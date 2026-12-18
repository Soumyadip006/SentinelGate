# Engineering Onboarding Notes

- Local development setup uses Python 3.11 virtual environments and FastAPI with uvicorn.
- Frontend dashboard uses React, Vite, and Tailwind CSS deployed behind Nginx.
- Distributed cache nodes replicate asynchronously to preserve low-latency read throughput.
- Always parameterize SQL queries and hash user passwords with Argon2 or bcrypt.

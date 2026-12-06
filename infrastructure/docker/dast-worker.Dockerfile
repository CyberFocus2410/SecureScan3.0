# The baseline does not have a verified isolation or authorization boundary for active jobs.
FROM python:3.11-slim-bookworm
USER 65534
CMD ["python", "-c", "raise SystemExit('Active testing worker is unavailable pending isolated-runner validation.')"]

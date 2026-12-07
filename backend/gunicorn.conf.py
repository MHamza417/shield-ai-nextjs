import os
bind = '0.0.0.0:8000'
workers = int(os.getenv('WEB_WORKERS', '3'))
threads = int(os.getenv('WEB_THREADS', '2'))
worker_class = 'gthread'
timeout = 90
graceful_timeout = 30
keepalive = 5
max_requests = 1000
max_requests_jitter = 100
accesslog = None  # Edge logs redact recovery/training URL tokens.
errorlog = '-'
forwarded_allow_ips = ''  # Django trusts forwarding metadata only inside the private edge network.

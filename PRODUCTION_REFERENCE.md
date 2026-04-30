# Guardian IPS — Production Reference Architecture

> This document describes how the Guardian pipeline would be deployed in a real production 
> environment. The simulation uses architectural shortcuts for demo convenience; this document 
> describes what production-grade equivalents would look like.

---

## Simulation vs Production: Key Differences

| Concern | Demo (Simulation) | Production |
|---------|------------------|------------|
| **IP Spoofing** | `X-Demo-Spoof-IP` header trick | Real attacker IPs from the network interface |
| **Stage 1 ML** | Detection-only (logs, no drop) | Full kernel `packet.drop()` after confidence threshold |
| **TLS Certificate** | Self-signed, generated at build | CA-signed cert (Let's Encrypt / internal CA) |
| **Proxy** | Python `BaseHTTPRequestHandler` | Nginx + ModSecurity, or HAProxy |
| **Database** | SQLite (single file) | PostgreSQL with connection pooling |
| **Deployment** | Single Docker container (host network) | Kubernetes / multi-node deployment |
| **ML Model** | Pre-trained static `.pkl` | Continuously retrained from live traffic |
| **Auth** | None | Mutual TLS + SOC operator authentication |
| **Alerting** | Dashboard only | SIEM integration (Splunk, ELK, Grafana) |
| **Persistence** | Ephemeral (no volume) | Persistent volumes + backup schedule |

---

## Production Stage 1: Kernel ML Engine

In production, Stage 1 enforces **packet drops** — not just logging.  
The ML model is retrained weekly from captured traffic labeled by the SOC.

```python
# production/kernel_engine.py (NOT executed in demo)

from netfilterqueue import NetfilterQueue
from scapy.all import IP, TCP
import joblib, json

class ProductionKernelEngine:
    CONFIDENCE_THRESHOLD = 0.92  # Only drop if confidence > 92%
    
    def __init__(self):
        self.model = joblib.load('/etc/guardian/models/tls_classifier.pkl')
        self.feature_map = json.load(open('/etc/guardian/models/feature_map.json'))
        self.block_cache = {}  # Populated from PostgreSQL via sync thread
        
    def process_packet(self, packet):
        """
        Full production packet handler.
        - Block known-bad IPs at line rate (in-memory cache)
        - ML-classify TLS ClientHellos with confidence threshold
        - Drop confirmed malicious packets
        - Log everything to syslog/SIEM
        """
        pkt = IP(packet.get_payload())
        src_ip = pkt.src
        
        # 1. Fast-path: already confirmed bad IP
        if src_ip in self.block_cache:
            packet.drop()
            self._log_to_siem('KERNEL_DROP', src_ip, 'Blocked IP (cache)')
            return
        
        # 2. TLS fingerprint inspection
        if pkt.haslayer(TCP):
            tcp = pkt[TCP]
            payload = getattr(tcp, 'load', b'') or b''
            features = self.extract_tls_features(payload)
            
            if features:
                proba = self.model.predict_proba([self.vectorize(features)])[0]
                label = self.model.classes_[proba.argmax()]
                confidence = proba.max()
                
                if label in self.MALICIOUS_TOOLS and confidence >= self.CONFIDENCE_THRESHOLD:
                    packet.drop()
                    self._add_to_block_cache(src_ip)
                    self._log_to_siem('ML_DROP', src_ip, f'{label} [{confidence:.0%}]')
                    return
        
        packet.accept()
    
    def _log_to_siem(self, action, ip, reason):
        """Production: ship logs to ELK / Splunk via syslog"""
        import syslog
        syslog.syslog(syslog.LOG_WARNING, f'GUARDIAN action={action} ip={ip} reason={reason}')
```

---

## Production Stage 3: WAF with ModSecurity

In production, replace the Python WAF with battle-tested ModSecurity:

```nginx
# /etc/nginx/sites-available/guardian (NOT executed in demo)

server {
    listen 443 ssl;
    server_name your-domain.com;
    
    ssl_certificate     /etc/letsencrypt/live/your-domain.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/your-domain.com/privkey.pem;
    ssl_protocols       TLSv1.2 TLSv1.3;
    ssl_ciphers         ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256;

    # ModSecurity WAF
    modsecurity on;
    modsecurity_rules_file /etc/modsecurity/main.conf;
    
    # Rate limiting (Stage 2 equivalent)
    limit_req_zone $binary_remote_addr zone=guardian:10m rate=6r/s;
    limit_req zone=guardian burst=3 nodelay;
    limit_req_status 429;
    
    location / {
        # Guardian Python backend (Stages 2/4)
        proxy_pass http://127.0.0.1:8001;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }
}
```

---

## Production Database: PostgreSQL

```python
# production/database.py (NOT executed in demo)

import asyncpg
import asyncio

class ProductionDB:
    """
    Production uses PostgreSQL with:
    - Connection pooling (asyncpg)
    - Partitioned events table (by day)
    - Indexed queries on ip_address, timestamp
    - Read replicas for the dashboard
    """
    
    SCHEMA = """
    CREATE TABLE IF NOT EXISTS events (
        id          BIGSERIAL PRIMARY KEY,
        timestamp   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        ip_address  INET NOT NULL,
        request_id  UUID,
        stage       VARCHAR(50),
        action      VARCHAR(20),
        reason      TEXT,
        country     VARCHAR(2),          -- GeoIP enrichment
        asn         VARCHAR(100)         -- ASN enrichment
    ) PARTITION BY RANGE (timestamp);
    
    CREATE TABLE IF NOT EXISTS active_blocks (
        ip          INET PRIMARY KEY,
        reason      TEXT,
        blocked_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        expires_at  TIMESTAMPTZ,         -- NULL = permanent
        blocked_by  VARCHAR(50)          -- 'ML', 'WAF', 'Behavioral', 'SOC'
    );
    
    -- High-speed lookup index
    CREATE INDEX CONCURRENTLY idx_events_ip_ts 
        ON events (ip_address, timestamp DESC);
    
    CREATE INDEX CONCURRENTLY idx_blocks_active 
        ON active_blocks (ip) WHERE expires_at IS NULL OR expires_at > NOW();
    """
    
    async def connect(self):
        self.pool = await asyncpg.create_pool(
            dsn='postgresql://guardian:password@db-host:5432/guardian',
            min_size=5, max_size=20,
            command_timeout=60
        )
```

---

## Production Alerting: SIEM Integration

```python
# production/alerting.py (NOT executed in demo)

import json
import requests
from datetime import datetime

class SIEMIntegration:
    """
    In production, all security events are forwarded to:
    - Splunk via HEC (HTTP Event Collector)
    - Elastic SIEM via Logstash
    - PagerDuty for high-severity incidents
    """
    
    SEVERITY_MAP = {
        'Stage 1 (ML Engine)': 'HIGH',
        'Stage 2 (Behavior Analysis)': 'MEDIUM',
        'Stage 3 (Payload WAF)': 'HIGH',
        'Stage 4 (Threat Intel)': 'CRITICAL',
    }
    
    def send_to_splunk(self, event: dict):
        payload = {
            "time": event['timestamp'],
            "host": "guardian-ips-01",
            "source": "guardian_pipeline",
            "sourcetype": "guardian:security",
            "event": {
                **event,
                "severity": self.SEVERITY_MAP.get(event['stage'], 'LOW'),
                "mitre_technique": self._map_to_mitre(event['reason'])
            }
        }
        requests.post(
            'https://splunk-hec.internal:8088/services/collector',
            headers={'Authorization': 'Splunk <HEC_TOKEN>'},
            json=payload,
            verify='/etc/ssl/certs/splunk-ca.pem'
        )
    
    def _map_to_mitre(self, reason: str) -> str:
        """Map Guardian detection reasons to MITRE ATT&CK techniques"""
        if 'SQL' in reason: return 'T1190 - Exploit Public-Facing Application'
        if 'Directory' in reason: return 'T1083 - File and Directory Discovery'
        if 'curl' in reason or 'wget' in reason: return 'T1105 - Ingress Tool Transfer'
        if 'Log4j' in reason or 'jndi' in reason: return 'T1203 - Exploitation for Client Execution'
        if 'XSS' in reason: return 'T1059.007 - JavaScript'
        return 'T1046 - Network Service Discovery'
```

---

## Production Deployment: Kubernetes

```yaml
# production/k8s/guardian-deployment.yaml (NOT executed in demo)

apiVersion: apps/v1
kind: DaemonSet  # Run on EVERY node for full coverage
metadata:
  name: guardian-ips
  namespace: security
spec:
  selector:
    matchLabels:
      app: guardian-ips
  template:
    spec:
      hostNetwork: true       # Required for NFQueue
      hostPID: true
      containers:
      - name: guardian-ips
        image: your-registry/guardian-ips:v2.0
        securityContext:
          capabilities:
            add: ["NET_ADMIN", "NET_RAW"]
        resources:
          limits:
            cpu: "2"
            memory: "512Mi"
          requests:
            cpu: "500m"
            memory: "128Mi"
        env:
        - name: DB_DSN
          valueFrom:
            secretKeyRef:
              name: guardian-secrets
              key: postgres-dsn
        - name: SIEM_TOKEN
          valueFrom:
            secretKeyRef:
              name: guardian-secrets
              key: splunk-hec-token
        volumeMounts:
        - name: ml-models
          mountPath: /etc/guardian/models
          readOnly: true
      volumes:
      - name: ml-models
        configMap:
          name: guardian-ml-models
```

---

## ML Model Retraining Pipeline (Production)

```python
# production/ml_training/retrain.py (NOT executed in demo)

"""
Production ML retraining runs weekly as a Kubernetes CronJob.
Labeled training data comes from SOC analyst review of flagged sessions.
"""

from sklearn.ensemble import GradientBoostingClassifier
from sklearn.model_selection import cross_val_score
import joblib

class ProductionMLTrainer:
    # Production uses GBM (better accuracy than Decision Tree used in demo)
    MODEL_CLASS = GradientBoostingClassifier
    MIN_ACCURACY = 0.97   # Don't deploy if accuracy drops below 97%
    
    def retrain(self, labeled_sessions: list):
        X, y = self.extract_features(labeled_sessions)
        
        model = self.MODEL_CLASS(
            n_estimators=200,
            max_depth=5,
            learning_rate=0.05
        )
        
        scores = cross_val_score(model, X, y, cv=5)
        if scores.mean() < self.MIN_ACCURACY:
            raise ValueError(f"Model accuracy {scores.mean():.1%} below threshold {self.MIN_ACCURACY:.1%}")
        
        model.fit(X, y)
        joblib.dump(model, '/etc/guardian/models/tls_classifier.pkl')
        print(f"✅ Model retrained: {scores.mean():.1%} accuracy ({len(labeled_sessions)} samples)")
```

---

## Summary: What the Demo Proves

The simulation demonstrates the **architectural correctness** of each layer:

1. **Stage 1** proves ML TLS fingerprinting can identify attack tools from raw bytes
2. **Stage 2** proves rate-based detection catches volumetric attacks
3. **Stage 3** proves deep payload inspection neutralizes application-layer attacks  
4. **Stage 4** proves active defense (tarpit) actively degrades attacker capability

The production reference above shows how each component would be hardened, scaled, and integrated into a real enterprise security stack.

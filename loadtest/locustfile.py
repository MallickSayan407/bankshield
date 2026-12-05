"""Optional: pip install locust ; locust -f loadtest/locustfile.py --host http://localhost:8000 -u 500 -r 50"""
import os, random
from locust import HttpUser, task, between

class Customer(HttpUser):
    wait_time = between(0.01, 0.1)
    @task
    def txn(self):
        u = f"user{random.randint(1, 5000)}"
        self.client.post("/api/v1/events", headers={"X-API-Key": os.getenv("SHIELD_API_KEY", "")},
                         json=dict(type="transaction", ip=f"192.0.2.{random.randint(1, 250)}", user_id=u, device_id=u + "-d",
                                   payee=f"p{random.randint(1, 300)}", amount=round(random.lognormvariate(6.5, .8), 2), status="approved"))

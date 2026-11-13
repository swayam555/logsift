"""Generate the bundled sample logs (deterministic: seeded RNG)."""
import json
import random
from datetime import datetime, timedelta
from pathlib import Path

HERE = Path(__file__).parent
rnd = random.Random(7)


def checkout():
    """App log for a checkout service: disk fills, DB writes fail, requests time out."""
    t = datetime(2026, 11, 12, 9, 0, 0)
    out = []
    users = [f"u{n}" for n in range(1000, 1400)]
    for i in range(1800):
        t += timedelta(milliseconds=rnd.randint(300, 1400))
        minute = (t - datetime(2026, 11, 12, 9, 0, 0)).seconds // 60
        ts = t.strftime("%Y-%m-%d %H:%M:%S,") + f"{t.microsecond // 1000:03d}"
        oid = rnd.randint(100000, 999999)
        r = rnd.random()
        if minute < 14:
            if r < 0.55:
                out.append(f"{ts} INFO  [http-nio-8080-exec-{rnd.randint(1, 40)}] c.s.checkout.OrderController - Order {oid} placed by {rnd.choice(users)} total={rnd.randint(199, 9999)}.00 INR in {rnd.randint(40, 180)} ms")
            elif r < 0.85:
                out.append(f"{ts} INFO  [scheduler-1] c.s.checkout.CartSweeper - Expired {rnd.randint(0, 30)} carts")
            elif r < 0.97:
                out.append(f"{ts} DEBUG [http-nio-8080-exec-{rnd.randint(1, 40)}] c.s.checkout.PriceCache - cache hit ratio {rnd.randint(88, 99)}%")
            else:
                out.append(f"{ts} WARN  [http-nio-8080-exec-{rnd.randint(1, 40)}] c.s.checkout.PaymentClient - Retrying payment call for order {oid} (attempt 2 of 3)")
        elif minute < 17:
            if r < 0.3:
                out.append(f"{ts} WARN  [disk-monitor] c.s.ops.DiskMonitor - Disk usage on /var/lib/postgresql at {rnd.randint(91, 99)}%")
            elif r < 0.7:
                out.append(f"{ts} INFO  [http-nio-8080-exec-{rnd.randint(1, 40)}] c.s.checkout.OrderController - Order {oid} placed by {rnd.choice(users)} total={rnd.randint(199, 9999)}.00 INR in {rnd.randint(300, 2400)} ms")
            else:
                out.append(f"{ts} WARN  [http-nio-8080-exec-{rnd.randint(1, 40)}] c.s.checkout.PaymentClient - Retrying payment call for order {oid} (attempt 2 of 3)")
        else:
            if r < 0.35:
                out.append(f"{ts} ERROR [http-nio-8080-exec-{rnd.randint(1, 40)}] c.s.checkout.OrderRepository - Failed to persist order {oid}")
                out.append("org.postgresql.util.PSQLException: ERROR: could not extend file \"base/16384/24576\": No space left on device")
                out.append("\tat org.postgresql.core.v3.QueryExecutorImpl.receiveErrorResponse(QueryExecutorImpl.java:2713)")
                out.append("\tat org.postgresql.jdbc.PgStatement.executeInternal(PgStatement.java:496)")
                out.append("\tat c.s.checkout.OrderRepository.save(OrderRepository.java:88)")
            elif r < 0.6:
                out.append(f"{ts} ERROR [http-nio-8080-exec-{rnd.randint(1, 40)}] c.s.checkout.OrderController - Request POST /api/orders timed out after 30000 ms")
            elif r < 0.75:
                out.append(f"{ts} WARN  [hikari-housekeeper] com.zaxxer.hikari.pool.HikariPool - HikariPool-1 - Connection is not available, request timed out after 30005ms (total={rnd.randint(18, 20)}, active=20, idle=0, waiting={rnd.randint(5, 60)})")
            elif r < 0.85:
                out.append(f"{ts} WARN  [disk-monitor] c.s.ops.DiskMonitor - Disk usage on /var/lib/postgresql at 100%")
            else:
                out.append(f"{ts} INFO  [scheduler-1] c.s.checkout.CartSweeper - Expired {rnd.randint(0, 30)} carts")
    (HERE / "checkout-incident.log").write_text("\n".join(out) + "\n")


def nginx():
    """Access log: a 502 burst from an upstream that refuses connections."""
    t = datetime(2026, 11, 12, 18, 30, 0)
    ips = [f"10.0.{rnd.randint(0, 9)}.{rnd.randint(2, 250)}" for _ in range(60)]
    paths = ["/", "/api/products", "/api/products/42", "/api/cart", "/static/app.js", "/api/search?q=shoes", "/login"]
    out = []
    for i in range(1500):
        t += timedelta(milliseconds=rnd.randint(100, 900))
        minute = (t - datetime(2026, 11, 12, 18, 30, 0)).seconds // 60
        p = rnd.choice(paths)
        status = 200
        if 8 <= minute < 11 and p.startswith("/api") and rnd.random() < 0.7:
            status = 502
        elif rnd.random() < 0.02:
            status = 404
        elif p == "/login" and rnd.random() < 0.15:
            status = 401
        size = rnd.randint(200, 50000) if status == 200 else 157
        rt = rnd.uniform(0.004, 0.25) if status != 502 else rnd.uniform(0.001, 0.01)
        out.append(f'{rnd.choice(ips)} - - [{t.strftime("%d/%b/%Y:%H:%M:%S")} +0530] "GET {p} HTTP/1.1" {status} {size} "-" "Mozilla/5.0" rt={rt:.3f}')
        if status == 502 and rnd.random() < 0.5:
            out.append(f'{t.strftime("%Y/%m/%d %H:%M:%S")} [error] 31#31: *{rnd.randint(1000, 99999)} connect() failed (111: Connection refused) while connecting to upstream, client: {rnd.choice(ips)}, server: shop, request: "GET {p} HTTP/1.1", upstream: "http://10.0.20.5:3000{p}"')
    (HERE / "nginx-502.log").write_text("\n".join(out) + "\n")


def worker_json():
    """JSON-lines log from a queue worker running out of memory."""
    t = datetime(2026, 11, 12, 2, 0, 0)
    out = []
    heap = 300
    for i in range(900):
        t += timedelta(seconds=rnd.randint(1, 4))
        heap += rnd.randint(0, 14)
        job = f"job-{rnd.randint(10000, 99999)}"
        if heap < 1900:
            out.append(json.dumps({"time": t.isoformat() + "Z", "level": "info", "service": "thumbnailer", "msg": f"processed {job} in {rnd.randint(80, 900)}ms", "heap_mb": heap}))
            if rnd.random() < 0.05:
                out.append(json.dumps({"time": t.isoformat() + "Z", "level": "warn", "service": "thumbnailer", "msg": f"slow job {job} took {rnd.randint(5000, 9000)}ms", "heap_mb": heap}))
        else:
            out.append(json.dumps({"time": t.isoformat() + "Z", "level": "error", "service": "thumbnailer", "msg": f"failed {job}: JavaScript heap out of memory", "heap_mb": heap}))
            out.append(json.dumps({"time": t.isoformat() + "Z", "level": "fatal", "service": "thumbnailer", "msg": "worker exited with code 134, restarting"}))
            heap = 300
    (HERE / "worker-oom.jsonl").write_text("\n".join(out) + "\n")


if __name__ == "__main__":
    checkout(); nginx(); worker_json()
    print("wrote", ", ".join(p.name for p in sorted(HERE.glob("*.[lj]*"))))

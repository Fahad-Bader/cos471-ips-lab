# COS 471 – Protected Network Lab files

Files for the Ubuntu-Sensor base VM (Sensor1, Sensor2 and IPS are linked clones of it).
Download them **once in the base VM while it still has internet (VMware NAT)**, before it is used in GNS3.

| File | Goes to | Used by |
|---|---|---|
| `local.rules` | `/etc/snort/rules/local.rules` | Snort on Sensor1 and Sensor2 (7 detection rules, sid 1000001–1000007) |
| `ips.py` | `/opt/ips/ips.py` | The central IPS: receives Snort alerts (UDP 5140) and blocks the attacker on Core-SW (ACL IPS-BLOCK) |

```
sudo apt update
sudo apt install -y snort tcpdump
sudo mkdir -p /opt/ips
REPO=https://raw.githubusercontent.com/Fahad-Bader/cos471-ips-lab/main
sudo curl -fsSL -o /etc/snort/rules/local.rules $REPO/local.rules
sudo curl -fsSL -o /opt/ips/ips.py $REPO/ips.py
sudo chmod 755 /opt/ips/ips.py
```

The IPS reads its settings (switch IP, user, password, whitelist) from `/etc/ips/ips.conf`, which each student
writes by hand (see the report). No password is stored in this repository.

---

<div dir="rtl">

## بالعربي

هذي ملفات جهاز **Ubuntu-Sensor** الأساسي (Base VM). أجهزة Sensor1 و Sensor2 و IPS كلها نسخ مرتبطة (Linked clones) منه.

**متى تحمّلها؟** مرة وحدة فقط داخل الـ Base VM، **وهو لسه متصل بالإنترنت عن طريق VMware NAT**، وقبل ما تضيفه لـ GNS3.
داخل GNS3 الأجهزة معزولة وما فيها إنترنت، وعشان كذا نحمّل كل شي قبل.

| الملف | مكانه داخل الجهاز | وش يسوي |
|---|---|---|
| `local.rules` | `/etc/snort/rules/local.rules` | قواعد Snort السبع اللي تكتشف الهجمات (Ping، Port scan، SQL injection، XSS، Command injection، Path traversal) |
| `ips.py` | `/opt/ips/ips.py` | برنامج الـ IPS: يستقبل تنبيهات الـ Sensors على UDP 5140، ويحجب المهاجم في Core-SW بإضافة سطر deny في ACL اسمه IPS-BLOCK |

**الأوامر:** نفس الأوامر اللي فوق، تنسخها وتشغلها بالترتيب.
- أول سطرين يثبتون Snort و tcpdump.
- السطر `REPO=...` يحفظ رابط المستودع في متغير، عشان أوامر التحميل تصير قصيرة.
- أوامر `curl` تحمّل الملفين وتحطهم في مكانهم مباشرة.
- `chmod 755` يخلي برنامج الـ IPS قابل للتشغيل.

**ملاحظة:** إعدادات الـ IPS (IP السويتش، اسم المستخدم، كلمة السر، القائمة البيضاء) تنكتب يدوياً في `/etc/ips/ips.conf` (موجودة في التقرير).
ما فيه أي كلمة سر داخل هذا المستودع.

</div>

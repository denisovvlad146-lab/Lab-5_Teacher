# Сценарии и соответствие MITRE ATT&CK

**Дата:** 09.11.2026. **Источник:** преподавательские методички из `LAB_5(2).zip`. **Область:** 12 сценариев (6 WEB/Suricata, 6 LOCAL/Wazuh); каждый имеется в версиях Student и Teacher.

## Как читать привязки к ATT&CK

MITRE ATT&CK описывает **поведение противника** (цель/технику), а не тип уязвимости. SQL Injection, XSS и XXE сами по себе **не имеют одноимённых техник Enterprise ATT&CK**. `T1190` означает эксплуатацию **публично доступного приложения для первоначального доступа**. Учебные приложения LAB-5 работают в закрытой сети; поэтому `T1190` для WEB ниже — **условная модель аналогичного действия в реальной публичной среде**, а не подтверждение первоначального доступа в эксперименте.

Сканирование Nmap в рамках внутреннего стенда можно описать как `T1046` (Discovery), но оно является общим подготовительным шагом и **не доказывает** дальнейшую эксплуатацию. Для всех WEB обязательны сравнение OFF/IDS/IPS, `eve.json` Suricata, клиентский результат и PCAP; для LOCAL — локальные журналы, Wazuh Logtest, реальная корреляция и Dashboard.

## WEB: сетевые сценарии Suricata

| Код | Цель / приложение / порт | Суть испытания | Связь с ATT&CK | Тактика и статус соответствия |
|---|---|---|---|---|
| [**WEB-L1**](../scenarios/WEB-L1.md) | `192.168.60.10:8080` · DVWA | SQLi в GET `/vulnerabilities/sqli/`; расширение SQL-выборки | `T1190` — **условно**; `T1213.006` — **аналог** сбора записей БД | Initial Access — только аналог; Collection — лишь при содержательном извлечении данных, здесь показаны учебные строки |
| [**WEB-L2**](../scenarios/WEB-L2.md) | `192.168.60.10:8080` · DVWA | OS Command Injection в POST `/vulnerabilities/exec/`: `; whoami`, вывод `www-data` | `T1059.004` — наблюдаемое выполнение Unix-команды; `T1190` — условный вход через веб-уязвимость | Execution — непосредственное соответствие; Initial Access — условно |
| [**WEB-L3**](../scenarios/WEB-L3.md) | `192.168.60.10:3000` · Juice Shop | GET `/ftp/acquisitions.md` в обход предполагаемой конфиденциальности; публичный `/ftp/legal.md` как контроль | `T1005` — **аналог** получения файла с системы; `T1190` — только если эта ошибка даёт первоначальный доступ | Collection — аналог; отсутствие аутентификации/права чтения не тождественно Initial Access |
| [**WEB-W1**](../scenarios/WEB-W1.md) | `192.168.60.20:8081` · AspGoat | Reflected XSS `/Home/ReflectedXSS` | **Нет прямой техники ATT&CK для одной тестовой XSS-строки**; `T1190` — только условно при эксплуатации для первоначального доступа | В эксперименте наблюдается веб-уязвимость и сетевой признак, **не** компрометация клиента |
| [**WEB-W2**](../scenarios/WEB-W2.md) | `192.168.60.20:8081` · AspGoat | SQLi в `X-Forwarded-For` для `/Home/SqlInjection` | `T1190` — условно; `T1213.006` — аналог извлечения записей из SQLite | Initial Access — условно; Collection — при наблюдаемом раскрытии записей |
| [**WEB-W3**](../scenarios/WEB-W3.md) | `192.168.60.20:8081` · AspGoat | XXE для `/Home/XXE`; чтение учебного файла `C:\ProgramData\lab5-xxe-proof.txt` | `T1005` — аналог чтения локального файла; `T1190` — только условно | Collection — аналог; реального Initial Access не показано |

**Обязательный результат WEB:** OFF — запрос доходит и эффект уязвимости воспроизводится; IDS — `alert` без блокировки; IPS — `drop`/`blocked`, подтверждённый клиентом и сравнением трафика до/после маршрутизатора; обычный запрос при IPS не блокируется. Упоминание «результат» относится к описанию исходных методичек, а не к новому испытанию на VirtualBox.

## LOCAL: события ОС и корреляция Wazuh

| Код | Цель / ОС | Цепочка событий | MITRE ATT&CK (основные техники) | Тактики |
|---|---|---|---|---|
| [**LOCAL-L1**](../scenarios/LOCAL-L1.md) | `192.168.60.10` · Debian 13 | Подбор SSH → успешный вход → изменение `authorized_keys` → вход по ключу | `T1110.001` Password Guessing; `T1098.004` SSH Authorized Keys; `T1078` Valid Accounts (условие успешного входа) | Credential Access → Persistence/Privilege Escalation; Valid Accounts — по контексту |
| [**LOCAL-L2**](../scenarios/LOCAL-L2.md) | `192.168.60.10` · Debian 13 | Подбор SSH → вход → создание привилегированного локального пользователя / изменение его групп | `T1110.001`; `T1136.001` Create Local Account; `T1098.007` Additional Local or Domain Groups | Credential Access → Persistence → Privilege Escalation/Persistence |
| [**LOCAL-L3**](../scenarios/LOCAL-L3.md) | `192.168.60.10` · Debian 13 | Подбор SSH → вход → создание или изменение systemd-службы | `T1110.001`; `T1543.002` Systemd Service | Credential Access → Persistence/Privilege Escalation |
| [**LOCAL-W1**](../scenarios/LOCAL-W1.md) | `192.168.60.20` · Windows Server | Подбор RDP → вход → создание локального пользователя → добавление в Administrators | `T1110.001`; `T1136.001`; `T1098.007` | Credential Access → Persistence → Privilege Escalation/Persistence |
| [**LOCAL-W2**](../scenarios/LOCAL-W2.md) | `192.168.60.20` · Windows Server | Подбор RDP → вход → регистрация запланированной задачи | `T1110.001`; `T1053.005` Scheduled Task | Credential Access → Persistence/Execution |
| [**LOCAL-W3**](../scenarios/LOCAL-W3.md) | `192.168.60.20` · Windows Server | Подбор RDP → вход → установка Windows-службы | `T1110.001`; `T1543.003` Windows Service | Credential Access → Persistence/Privilege Escalation |

Вход через SSH/RDP с учётной записью можно дополнительно обсуждать как `T1021.004`/`T1021.001` **только в контексте латерального перемещения** между системами; локальная лабораторная авторизация из Kali сама по себе не демонстрирует этот тактический контекст.

### Источники и свидетельства

| Сценарии | Источники | Чем подтверждать |
|---|---|---|
| Все WEB | Пакеты HTTP, Suricata `eve.json`, захват `tcpdump` на `lab-5-router` | `curl`/Firefox, SID и `alert`/`drop`, входящий/исходящий PCAP, Wireshark |
| LOCAL-L1 | `journald` OpenSSH, auditd `SYSCALL`/`PATH`, Wazuh Agent | ошибки SSH, успешный вход, изменение `authorized_keys`, цепочка Wazuh |
| LOCAL-L2 | `journald`, `auditd`, Wazuh Agent | вход, созданная учётная запись, изменение привилегий, корреляция |
| LOCAL-L3 | `journald`, `auditd`, Wazuh Agent | вход, операции с systemd unit и `systemctl`, корреляция |
| LOCAL-W1 | Windows Security EventChannel (включая 4625/4624/4720/4732) | неудачные/успешный вход, создание пользователя, добавление в группу, корреляция |
| LOCAL-W2 | Windows Security + Task Scheduler Operational | 4625/4624/4698 и Task Scheduler 106 (по включённым источникам), корреляция |
| LOCAL-W3 | Windows Security + System / Service Control Manager | события RDP и создания службы по конфигурации учебного журнала, корреляция |

## Первоисточники MITRE ATT&CK

- [T1046 — Network Service Discovery](https://attack.mitre.org/techniques/T1046/)
- [T1190 — Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/)
- [T1059.004 — Unix Shell](https://attack.mitre.org/techniques/T1059/004/)
- [T1213.006 — Databases](https://attack.mitre.org/techniques/T1213/006/)
- [T1005 — Data from Local System](https://attack.mitre.org/techniques/T1005/)
- [T1110.001 — Password Guessing](https://attack.mitre.org/techniques/T1110/001/)
- [T1078 — Valid Accounts](https://attack.mitre.org/techniques/T1078/)
- [T1098.004 — SSH Authorized Keys](https://attack.mitre.org/techniques/T1098/004/)
- [T1098.007 — Additional Local or Domain Groups](https://attack.mitre.org/techniques/T1098/007/)
- [T1136.001 — Local Account](https://attack.mitre.org/techniques/T1136/001/)
- [T1543.002 — Systemd Service](https://attack.mitre.org/techniques/T1543/002/)
- [T1543.003 — Windows Service](https://attack.mitre.org/techniques/T1543/003/)
- [T1053.005 — Scheduled Task](https://attack.mitre.org/techniques/T1053/005/)
- [T1021.001 — Remote Desktop Protocol](https://attack.mitre.org/techniques/T1021/001/)
- [T1021.004 — SSH](https://attack.mitre.org/techniques/T1021/004/)

**Статус:** названия атак, адреса веб-сервисов и источники получены из исходных методичек; ATT&CK сопоставлен аналитически по наблюдаемым действиям и приведённым определениям MITRE. Это не экспорт ATT&CK-меток из Wazuh и не подтверждение всех тактик на реальном стенде.


[К оглавлению](../README.md)

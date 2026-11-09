# LOCAL-L1 — обнаружение SSH-перебора и закрепления через `authorized_keys` в Wazuh SIEM

[К оглавлению](../README.md) · [Варианты](../common/variants_1_18.md) · [Стенд](../common/stand_preparation_IDS_IPS_SIEM.md) · [Правила Wazuh](../guides/wazuh_rules_guide.md)

> **Статус доказательств.** Скриншоты и фактические результаты относятся к исходным прогонам LAB-5. Команды захвата адаптированы к определению интерфейса по IP. Повторная проверка этих редакций на VirtualBox не выполнялась; имена интерфейсов на исторических кадрах могут отличаться. Реконструированные сигнатуры, если так обозначены в исходном тексте, требуют проверки при воспроизведении.

**Преподавательский экземпляр — методика и полностью заполненный отчёт.**  
**Среда исходной апробации:** KVM/libvirt · Kali Linux · Debian 13 · Ubuntu 24.04 · OpenSSH · auditd · Wazuh 4.14.9.  
**Сценарий:** локальные события journald и auditd; Suricata на маршрутизаторе выключена.
**Дата контрольного эксперимента:** 3 ноября 2026 г.
**Принцип выполнения:** для воспроизведения атаки команды даны полностью. Оцениваются самостоятельное подключение источников, анализ журналов, собственные правила обнаружения, корреляция и обоснованные выводы. Все конфигурации создавайте командами терминала (`tee`, `python3`, `install`), не ручным редактированием.
> **Безопасность.** Только разрешённый изолированный стенд; перед выполнением снимки ВМ. Не ослабляйте пароль пользователя и не записывайте действующий пароль в словарь Hydra. Не передавайте приватные SSH-ключи. После проверки восстановите учебный снапшот или точечно удалите только учебные изменения.
## 1. Цель, проверяемые навыки и критерии приёмки
**Цель:** на основе системных журналов выявить многоэтапное событие: сканирование SSH → контролируемые неверные пароли → успешный парольный вход → добавление ключа в `authorized_keys` → вход по ключу; объединить события в итоговую тревогу SIEM.
**Студент должен уметь:** (1) проверить автономный стенд и время, (2) подключить установленный Wazuh Agent через `ossec.conf`, (3) самостоятельно добавить источники `journald` и auditd, (4) настроить аудит файла, (5) проанализировать `sshd-session`, `SYSCALL`, `PATH`, (6) написать пять правил событий `100101–100105` и три правила корреляции `100106–100108`, (7) проверить полную положительную последовательность в Logtest и на реальном потоке, (8) объяснить ограничения атрибуции.
**Форма отчёта:** соответствующий студенческий файл сценария; студент заполняет его собственными правилами, результатами, скриншотами и выводами. Итог оформляется для сдачи в DOCX/PDF.
**MITRE ATT&CK:** `T1110.001` Password Guessing, `T1078` Valid Accounts, `T1098.004` SSH Authorized Keys. Успешный вход по паролю или ключу сам по себе не является атакой без контекста.
## 2. Топология и исходное состояние
| ВМ | ОС / назначение | Лабораторный адрес |
|---|---|---|
| `lab-5-attack` | Kali Linux, атака | `192.168.50.10/24` |
| `lab-5-router` | Debian 13, межсегментный маршрутизатор | `192.168.50.1/24`, `192.168.60.1/24` |
| `lab-5-linux-ep` | Debian 13, OpenSSH, auditd, агент | `192.168.60.10/24` |
| `lab-5-wazuh-server` | Ubuntu 24.04, Wazuh Manager/Indexer/Dashboard | `192.168.60.30` |
Windows Endpoint может присутствовать в стенде, но **в варианте LOCAL-L1 не участвует**. Suricata OFF. Здесь SIEM получает данные из операционной системы, а не анализирует содержание SSH-трафика.
```mermaid
flowchart TD
  K["Kali"] --> R["Router"]
  R --> L["Linux Endpoint"]
  L --> J["journald и auditd"]
  J --> A["Wazuh Agent"]
  A --> W["Wazuh Server / Dashboard"]
```
### 2.1 Проверка ВМ — выполнять до начала эксперимента
**ВМ `lab-5-linux-ep`:**
```bash
hostname
ip -br addr
for service in ssh auditd wazuh-agent; do
  printf '%-16s ' "$service"; systemctl is-active "$service"
done
date -u -Is
```
**ВМ `lab-5-router`:**
```bash
hostname
ip -br addr
cat /proc/sys/net/ipv4/ip_forward
sudo /usr/local/sbin/lab5-suricata-mode status
```
**ВМ `lab-5-wazuh-server`:**
```bash
sudo systemctl is-active wazuh-manager wazuh-indexer wazuh-dashboard filebeat
sudo /var/ossec/bin/agent_control -l
```
**Все Linux-ВМ:** `date -u -Is` и `timedatectl status`; при рассогласовании остановить эксперимент и исправить время. На Debian 13 проверка `cat /proc/sys/net/ipv4/ip_forward` не требует установленной команды `sysctl`.
**Исходное состояние стенда:** Linux SSH/auditd/agent active; Manager/Indexer/Dashboard/Filebeat active; IP forwarding=1; Suricata OFF; Linux-агент ID 001 Active. Перед атакой необходимо проверить синхронизацию времени.
#### 01. Проверка Linux Endpoint
![Проверка Linux Endpoint](../images/LOCAL-L1/01_stand-linux.png)
*Рисунок 01 — Проверка Linux Endpoint.*
**Результат и оценка:** Службы активны; IP 192.168.60.10.
#### 02. Проверка маршрутизатора
![Проверка маршрутизатора](../images/LOCAL-L1/02_router-routing-suricata-off.png)
*Рисунок 02 — Проверка маршрутизатора.*
**Результат и оценка:** На интерфейсах 192.168.50.1/24 и 192.168.60.1/24; IP forwarding=1; Suricata OFF.
#### 03. Подключённый Linux-агент
![Подключённый Linux-агент](../images/LOCAL-L1/03_wazuh-services-agent-active.png)
*Рисунок 03 — Подключённый Linux-агент.*
**Результат и оценка:** Linux Agent 001 Active; отключённый Windows-агент не влияет.
## 3. Самостоятельное подключение Wazuh Agent к Manager
**Назначение:** служба `wazuh-agent=active` означает только работу процесса. Нужна регистрация Linux Endpoint в Wazuh Manager (`Active`). В эталоне агент уже был зарегистрирован; на подготовленном студенческом образе адрес сервера должен потребовать настройки. **Не удаляйте весь файл `ossec.conf` и не переустанавливайте агент**.
**ВМ `lab-5-linux-ep`:** установите в существующем `<client><server>` адрес `192.168.60.30`. Команда сохраняет остальные настройки и создаёт резервную копию:
```bash
sudo cp -a /var/ossec/etc/ossec.conf /var/ossec/etc/ossec.conf.bak-local-l1a
sudo python3 - <<'PY_AGENT'
from pathlib import Path
import re
p = Path('/var/ossec/etc/ossec.conf')
s = p.read_text()
pattern = re.compile(r'(<client>.*?<server>.*?<address>)(.*?)(</address>)', re.S)
if not pattern.search(s):
    raise SystemExit('Ошибка: не найден client/server/address; проверьте ossec.conf')
s = pattern.sub(lambda m: m.group(1) + '192.168.60.30' + m.group(3), s, count=1)
p.write_text(s)
print('Адрес менеджера в блоке client/server установлен')
PY_AGENT
sudo grep -A 12 '<client>' /var/ossec/etc/ossec.conf | head -n 15
sudo systemctl restart wazuh-agent
sudo systemctl is-active wazuh-agent
```
**ВМ `lab-5-wazuh-server`:**
```bash
sudo /var/ossec/bin/agent_control -l
```
**Если подключения нет:** проверьте, запущен ли менеджер, сетевой доступ к 192.168.60.30, порт 1514/TCP, при регистрации 1515/TCP, ошибки `/var/ossec/logs/ossec.log`. При ошибках регистрации привлеките преподавателя, не создавайте случайные дополнительные агенты.
**Результат связи Agent–Manager:** Агент ID 001, lab-5-linux-ep, Active.
#### 04. Агент Active в Dashboard или Manager
*Рисунок 04 — Агент Active в Dashboard или Manager.*

**Доказательство:** фактический результат приведён в таблице/журнале выше; отдельный кадр не предоставлен.
**Результат и оценка:** В апробации статус Active виден на серверном скриншоте 03; отдельный Agent Summary не был приложен.
## 4. Подключение локальных источников journald и auditd
**Зачем:** `journald` хранит события SSH-аутентификации, `/var/log/audit/audit.log` — изменения файлов/системные вызовы. Агент должен самостоятельно собирать **оба** источника. Декодер разбирает поля, а написанное студентом правило определяет, какие действия опасны. Глобальное JSON-архивирование (`logall_json`) **не требуется**.
**ВМ `lab-5-linux-ep`:** добавьте отсутствующие блоки `<localfile>` командой без открытия редактора:
```bash
sudo python3 - <<'PY_SOURCES'
from pathlib import Path
import re
p = Path('/var/ossec/etc/ossec.conf')
s = p.read_text()
blocks = [
 ('journald', """<localfile>
  <log_format>journald</log_format>
  <location>journald</location>
</localfile>"""),
 ('/var/log/audit/audit.log', """<localfile>
  <log_format>audit</log_format>
  <location>/var/log/audit/audit.log</location>
</localfile>""")
]
for location, block in blocks:
    found = re.search(r'<localfile>.*?<location>\s*' + re.escape(location) +
                      r'\s*</location>.*?</localfile>', s, re.S)
    if found:
        print('Уже добавлен источник:', location)
        continue
    pos = s.rfind('</ossec_config>')
    if pos < 0:
        raise SystemExit('Ошибка: не найден закрывающий тег ossec_config')
    s = s[:pos] + '  ' + block + '\n' + s[pos:]
    print('Добавлен источник:', location)
p.write_text(s)
PY_SOURCES
sudo systemctl restart wazuh-agent
sudo grep -A 3 '<log_format>journald</log_format>' /var/ossec/etc/ossec.conf
sudo grep -A 3 '<log_format>audit</log_format>' /var/ossec/etc/ossec.conf
```
Проверьте, что Logcollector читает источники:
```bash
sudo grep -aEi 'audit.log|journald|logcollector' /var/ossec/logs/ossec.log | tail -n 25
sudo journalctl -t sshd-session -n 20 --no-pager
sudo auditctl -s
sudo ls -lh /var/log/audit/audit.log
```
**Особенность Debian 13:** события аутентификации регистрирует `sshd-session`. Поэтому `journalctl -t sshd` может не показывать `Failed password`; проверяйте `-t sshd-session`. Фильтры `--since` корректны только при синхронном времени.
**Фактические источники:** В `ossec.conf` подключены `journald` и `audit` (`/var/log/audit/audit.log`). В агентском логе подтверждена строка `Analyzing file: /var/log/audit/audit.log`. auditd enabled=1, lost=0 на этапе проверки.
#### 05. Источники в ossec.conf
![Источники в ossec.conf](../images/LOCAL-L1/06_wazuh-journald-audit-sources.png)
*Рисунок 05 — Источники в ossec.conf.*
**Результат и оценка:** Оба блока присутствуют.
#### 06. Logcollector получает audit.log
![Logcollector получает audit.log](../images/LOCAL-L1/27_wazuh-audit-logcollector.png)
*Рисунок 06 — Logcollector получает audit.log.*
**Результат и оценка:** На скриншоте видна запись `Analyzing file: /var/log/audit/audit.log`.
**Самостоятельный вывод о двух источниках:**
**Объяснение:** OpenSSH предоставляет строки аутентификации с IP и учётной записью; auditd фиксирует операции над файлами с UID, audit.key и путём, но без IP удалённого клиента.
## 5. Подготовка SSH-доступа и точечного аудита authorized_keys
Используем только существующую учебную учётную запись `lab-5-linux-ep` (UID 1000, на эталоне состоит в `sudo`). Не создаём слабых аккаунтов, **не меняем пароль**, его вводят вручную.
**ВМ `lab-5-linux-ep`:**
```bash
id lab-5-linux-ep
sudo sshd -T | grep -E '^(passwordauthentication|pubkeyauthentication|permitrootlogin|maxauthtries) '
install -d -m 700 "$HOME/.ssh"
touch "$HOME/.ssh/authorized_keys"
chmod 600 "$HOME/.ssh/authorized_keys"
ls -ld "$HOME/.ssh"
ls -l "$HOME/.ssh/authorized_keys"
```
Ожидаемые разрешения: `700` для `.ssh`, `600` для `authorized_keys`. Содержимое существующего файла не очищайте.
**ВМ `lab-5-linux-ep`:** контролируем **конкретный файл**, а не весь каталог:
```bash
if ! sudo auditctl -l | grep -q 'lab5_authorized_keys'; then
  sudo auditctl -w /home/lab-5-linux-ep/.ssh/authorized_keys     -p wa -k lab5_authorized_keys
fi
sudo auditctl -l | grep lab5_authorized_keys
```
**Разбор параметров:** `-w` путь к объекту, `-p wa` запись и изменение атрибутов, `-k` метка записи аудита. Наблюдение временное до перезагрузки. Для постоянного варианта, если потребует преподаватель:
```bash
sudo tee /etc/audit/rules.d/90-lab5-authorized-keys.rules >/dev/null <<'EOF_AUDIT'
-w /home/lab-5-linux-ep/.ssh/authorized_keys -p wa -k lab5_authorized_keys
EOF_AUDIT
sudo augenrules --load
sudo auditctl -l | grep lab5_authorized_keys
```
**Результат контроля:** Установлено `-w /home/lab-5-linux-ep/.ssh/authorized_keys -p wa -k lab5_authorized_keys`; исходные права 700/600.
#### 07. Права SSH-каталога
![Права SSH-каталога](../images/LOCAL-L1/09_authorized-keys-permissions.png)
*Рисунок 07 — Права SSH-каталога.*
**Результат и оценка:** Файл создан, 700/600.
#### 08. Точечное правило auditd
![Точечное правило auditd](../images/LOCAL-L1/31_specific-audit-watch.png)
*Рисунок 08 — Точечное правило auditd.*
**Результат и оценка:** Правило на файл успешно установлено.
## 6. Воспроизведение учебной атаки — команды полностью готовы
**Здесь не требуется самостоятельно подбирать атаку.** Используются фиксированные команда и параметры. События сначала генерируются для анализа журналов, затем после разработки правил эксперимент повторяется с новым ключом. Все действия — исключительно на собственном стенде.
### 6.1 Разведка Nmap (Kali)
```bash
nmap -Pn -sT -sV -p 22 --reason 192.168.60.10
```
**Наблюдение:** Порт `22/tcp open`, обнаружена служба OpenSSH на Linux Endpoint через маршрутизатор.
#### 09. Nmap — обнаружение SSH
![Nmap — обнаружение SSH](../images/LOCAL-L1/04_nmap-ssh-open.png)
*Рисунок 09 — Nmap — обнаружение SSH.*
**Результат и оценка:** SSH открыт.
### 6.2 Подготовка и запуск Hydra (Kali)
```bash
cat > "$HOME/local-l1a-passwords.txt" <<'EOF_PASS'
Lab5Wrong001!
Lab5Wrong002!
Lab5Wrong003!
Lab5Wrong004!
Lab5Wrong005!
EOF_PASS
chmod 600 "$HOME/local-l1a-passwords.txt"
wc -l "$HOME/local-l1a-passwords.txt"
hydra -l lab-5-linux-ep -P "$HOME/local-l1a-passwords.txt"   -s 22 -t 1 -W 2 -V ssh://192.168.60.10
```
**Важно:** в словаре только неверные пароли; действующий пароль не хранится на диске в открытом виде. Пять SSH-ошибок могут возникнуть в **одном TCP-сеансе**, поэтому количество SYN-пакетов не равно количеству неудачных аутентификаций.
**Наблюдение:** Hydra выполнила пять проверок, действующий пароль не найден. Локальный журнал показал пять записей `Failed password` от IP `192.168.50.10`.
#### 10. Hydra — контролируемый SSH-перебор
![Hydra — контролируемый SSH-перебор](../images/LOCAL-L1/11_hydra-five-attempts.png)
*Рисунок 10 — Hydra — контролируемый SSH-перебор.*
**Результат и оценка:** 5 попыток, правильный пароль отсутствует.
**ВМ `lab-5-linux-ep`: анализ непосредственно после атаки:**
```bash
sudo journalctl -t sshd-session --since '20 minutes ago' --no-pager   | grep -E 'Failed password|Invalid user|authentication failure'   | tail -n 20
```
#### 11. Пять ошибок SSH в journald
![Пять ошибок SSH в journald](../images/LOCAL-L1/12_ssh-failed-password-journal.png)
*Рисунок 11 — Пять ошибок SSH в journald.*
**Результат и оценка:** Пять `Failed password` с адресом 192.168.50.10; один исходный порт допустим.
### 6.3 Успешный парольный вход (Kali)
```bash
ssh -o PubkeyAuthentication=no -o PreferredAuthentications=password   lab-5-linux-ep@192.168.60.10 'whoami; hostname' 
```
**Наблюдение:** Получен `lab-5-linux-ep` дважды; в журнальной строке `Accepted password` зафиксирован адрес 192.168.50.10.
#### 12. Вход по паролю
![Вход по паролю](../images/LOCAL-L1/13_password-login.png)
*Рисунок 12 — Вход по паролю.*
**Результат и оценка:** Команда `whoami; hostname` выполнена.
### 6.4 Создание и добавление ключа (Kali)
```bash
ssh-keygen -t ed25519   -f "$HOME/.ssh/lab5_local_l1a" -N '' -C 'LOCAL-L1-TEST'
ssh -o PubkeyAuthentication=no -o PreferredAuthentications=password   lab-5-linux-ep@192.168.60.10   'umask 077; cat >> ~/.ssh/authorized_keys'   < "$HOME/.ssh/lab5_local_l1a.pub"
```
Передаётся только **публичная** часть ключа; закрытый ключ остаётся на Kali. Если имя ключа занято, используйте иной суффикс. Не перезаписывайте существующие ключи.
**Наблюдение:** После добавления публичного ключа auditd зафиксировал успешный `openat`, запись `PATH` `/home/lab-5-linux-ep/.ssh/authorized_keys` и метку `lab5_authorized_keys`.
#### 13. Добавление публичного ключа
![Добавление публичного ключа](../images/LOCAL-L1/14_ssh-key-add.png)
*Рисунок 13 — Добавление публичного ключа.*
**Результат и оценка:** Команда `cat >>` выполнилась по SSH.
**ВМ `lab-5-linux-ep`: журнал аудита:**
```bash
sudo ausearch -k lab5_authorized_keys -ts recent -i
# Если часы/окно не совпадают — без фильтра:
sudo ausearch -k lab5_authorized_keys -i | tail -n 35
```
#### 14. auditd фиксирует запись файла
![auditd фиксирует запись файла](../images/LOCAL-L1/32_auditd-authorized-keys-event.png)
*Рисунок 14 — auditd фиксирует запись файла.*
**Результат и оценка:** В связанном событии есть SYSCALL, PATH, PROCTITLE; путь authorized_keys.
### 6.5 Вход только по ключу (Kali)
```bash
ssh -i "$HOME/.ssh/lab5_local_l1a"   -o IdentitiesOnly=yes -o PreferredAuthentications=publickey   -o PasswordAuthentication=no   lab-5-linux-ep@192.168.60.10 'whoami; hostname' 
```
**ВМ `lab-5-linux-ep`:**
```bash
sudo journalctl -t sshd-session -n 30 --no-pager  | grep -E 'Accepted password|Accepted publickey' 
```
**Наблюдение:** Вход по ключу без пароля успешен; в journald есть `Accepted publickey` после события `Accepted password`.
#### 15. Вход по ключу
![Вход по ключу](../images/LOCAL-L1/15_ssh-key-login.png)
*Рисунок 15 — Вход по ключу.*
**Результат и оценка:** Повторный вход выполнен без пароля.
## 7. Самостоятельный анализ журналов и декодеров Wazuh
**Зачем:** нельзя написать корректное правило, не зная, какие поля уже извлекаются штатными декодерами. Студент не пишет новый декодер для SSH/auditd, а исследует `Phase 1/Phase 2`.
**ВМ `lab-5-linux-ep`:** создайте образцы SSH-событий из реально зарегистрированного журнала:
```bash
sudo journalctl -t sshd-session --no-pager  | grep 'Failed password' | tail -n 1 > /tmp/local-l1a-ssh-failed.log
sudo journalctl -t sshd-session --no-pager  | grep 'Accepted password' | tail -n 1 > /tmp/local-l1a-ssh-accepted.log
sudo journalctl -t sshd-session --no-pager  | grep 'Accepted publickey' | tail -n 1 > /tmp/local-l1a-ssh-pubkey.log
scp /tmp/local-l1a-ssh-*.log   lab-5-wazuh-server@192.168.60.30:/tmp/
```
**ВМ `lab-5-wazuh-server`:**
```bash
for type in failed accepted pubkey; do
  echo "=== SSH $type ==="
  sudo /var/ossec/bin/wazuh-logtest < "/tmp/local-l1a-ssh-$type.log"     | grep -E 'Phase [123]|name:|dstuser:|srcip:|id:'
done
```
У `auditd` сообщения с одинаковым идентификатором `msg=audit(...)` образуют связанный набор `SYSCALL`, `PATH`, `PROCTITLE`; корректная агрегированная запись может включать `audit.file.name`. Не приписывайте IP SSH-клиента полям auditd: в данном событии он отсутствует. Перед разработкой `100104` сначала изучите реальный `SYSCALL` и его `PATH`.
**ВМ `lab-5-linux-ep`:**
```bash
sudo ausearch -k lab5_authorized_keys -i | tail -n 25
sudo grep -a 'type=SYSCALL' /var/log/audit/audit.log   | grep -F 'key="lab5_authorized_keys"' | tail -n 1
```
**Если нужен образец для Logtest:** передайте последнюю строку SYSCALL в файл и скопируйте на Wazuh Server, но помните: одна строка SYSCALL может не содержать путь из PATH. Для проверки **полного** события удобнее получить реальное оповещение Wazuh после создания собственного правила; на эталоне `data.audit.file.name` присутствовало в Dashboard.
**Таблица результатов декодирования (заполняется непосредственно здесь):**
| Источник и поле | Значение в вашей записи | Зачем нужно при детектировании |
|---|---|---|
| SSH `program_name` | `sshd-session` | Идентифицирует процесс OpenSSH в Debian 13 |
| SSH декодер | `sshd` | Позволяет выбрать сообщения через `decoded_as` |
| SSH `srcip` | `192.168.50.10` | Связывает попытки входа по одному IP |
| SSH `dstuser` | `lab-5-linux-ep` | Имя атакуемой учётной записи |
| audit `audit.type` | `SYSCALL` | Тип зарегистрированной операции |
| audit `audit.key` | `lab5_authorized_keys` | Выбирает точечное правило аудита файла |
| audit `audit.auid` | `1000` | Локальная учётная запись, инициировавшая сеанс |
| audit `audit.success` | `yes` | Успешная операция |
| audit `audit.file.name` | `/home/lab-5-linux-ep/.ssh/authorized_keys` | Указывает конкретный контролируемый файл |
#### 16. Logtest SSH (Phase 2)
![Logtest SSH (Phase 2)](../images/LOCAL-L1/19_first-rule-logtest.png)
*Рисунок 16 — Logtest SSH (Phase 2).*
**Результат и оценка:** Штатный `sshd` декодировал srcip и пользователя, Phase 3 после пользовательского правила.
#### 17. Журнал и декодирование auditd
![Журнал и декодирование auditd](../images/LOCAL-L1/30_auditd-decoder-logtest.png)
*Рисунок 17 — Журнал и декодирование auditd.*
**Результат и оценка:** Декодер `auditd` извлёк audit.key, auid и success; в живом alert также присутствовал audit.file.name.
**Вывод об источниках:** journald даёт IP клиента, тип авторизации и пользователя; auditd даёт UID, системный вызов, audit.key и путь. Без дополнительного обогащения общего SSH-session ID в событии изменения файла нет.
## 8. Разработка собственных детекторов 100101–100105
**Главное самостоятельное задание:** в исходном студенческом шаблоне штатные SSH/auditd детекторы исключены, но декодеры остаются. Не ссылаться на исключённые стандартные ID. Разработайте собственные правила Wazuh; используйте найденные в `Phase 2` поля и объясните каждый фильтр. Синтаксис XML проверяйте через `wazuh-analysisd -t`.
| ID | Требуется обнаружить | Уровень | Требования к условиям |
|---|---|---|---|
| `100101` | Одна неудачная SSH-аутентификация | 5 | `sshd`; строка `Failed password`; T1110.001 |
| `100102` | Пять ошибок с одного IP за 120 секунд | 10 | `100101`, порог/окно, совпадение `srcip`; T1110.001 |
| `100103` | Успешный вход по паролю | 5 | `sshd`; строка `Accepted password`; T1078 |
| `100104` | Запись в `authorized_keys`, зафиксированная auditd | 9 | `auditd`; `audit.type=SYSCALL`, `audit.key=lab5_authorized_keys`, `audit.success=yes`; T1098.004 |
| `100105` | Успешный вход по SSH-ключу | 6 | `sshd`; строка `Accepted publickey`; T1078 |
**Рекомендуемые элементы языка:** `decoded_as`, `match`, `field`, `frequency`, `timeframe`, `same_srcip`, `if_matched_sid`, `mitre`, `description`. В Wazuh имя `dstuser` — поле события; это **не** значит, что допустим `<dstuser>` как XML-тег. Для сопоставления пользователя используется `<user>` (проверено на стенде).
### 8.1 Создание XML через терминал
**Преподавательское решение.** Следующая команда содержит весь реально апробированный набор детекторов (не выдавать в качестве решения студентам):
```bash
sudo tee /var/ossec/etc/rules/100100-local-l1a.xml > /dev/null <<'EOF_RULES'
<group name="local_l1a,">

  <rule id="100101" level="5">
    <decoded_as>sshd</decoded_as>
    <match>Failed password</match>
    <description>LOCAL-L1: SSH password authentication failed</description>
    <mitre>
      <id>T1110.001</id>
    </mitre>
  </rule>

  <rule id="100102" level="10" frequency="5" timeframe="120">
    <if_matched_sid>100101</if_matched_sid>
    <same_srcip />
    <description>LOCAL-L1: SSH brute-force detected from $(srcip)</description>
    <mitre>
      <id>T1110.001</id>
    </mitre>
  </rule>

  <rule id="100103" level="5">
    <decoded_as>sshd</decoded_as>
    <match>Accepted password for</match>
    <description>LOCAL-L1: Successful SSH password authentication</description>
    <mitre>
      <id>T1078</id>
    </mitre>
  </rule>

  <rule id="100104" level="9">
    <decoded_as>auditd</decoded_as>
    <field name="audit.type">^SYSCALL$</field>
    <field name="audit.key">^lab5_authorized_keys$</field>
    <field name="audit.success">^yes$</field>
    <description>LOCAL-L1: SSH authorized_keys file modified</description>
    <mitre>
      <id>T1098.004</id>
    </mitre>
  </rule>

  <rule id="100105" level="6">
    <decoded_as>sshd</decoded_as>
    <match>Accepted publickey for</match>
    <description>LOCAL-L1: Successful SSH publickey authentication</description>
    <mitre>
      <id>T1078</id>
    </mitre>
  </rule>

</group>
EOF_RULES
```
**ВМ `lab-5-wazuh-server`:**
```bash
sudo /var/ossec/bin/wazuh-analysisd -t
sudo systemctl restart wazuh-manager
sudo systemctl is-active wazuh-manager
```
#### 18. Собственный XML для правил 100101–100105
![Собственный XML для правил 100101–100105](../images/LOCAL-L1/18_first-rule-xml.png)
*Рисунок 18 — Собственный XML для правил 100101–100105.*
**Результат и оценка:** Эталонный файл создавался tee; финальный XML целиком приведён выше.
### 8.2 Наблюдения исходной апробации отдельных детекторов

Следующие кадры сохранены как результаты исходной апробации отдельных событий. Они не задают дополнительных тестов: в порядке выполнения работы проводится один положительный Logtest полной цепочки из раздела 10, затем повторный реальный эксперимент. Исследование декодирования Phase 2 выполняется в разделе 7.

#### 19. Правило 100101: одиночный SSH-отказ
![Правило 100101: одиночный SSH-отказ](../images/LOCAL-L1/21_dashboard-rule100101.png)
*Рисунок 19 — Правило 100101: одиночный SSH-отказ.*
**Результат и оценка:** Wazuh Manager подтвердил правило 100101 уровня 5.
#### 20. Правило 100102: серия SSH-отказов
![Правило 100102: серия SSH-отказов](../images/LOCAL-L1/23_dashboard-rule100102.png)
*Рисунок 20 — Правило 100102: серия SSH-отказов.*
**Результат и оценка:** Wazuh Manager зарегистрировал Brute Force уровня 10.
#### 21. Правило 100103: успешный парольный вход
![Правило 100103: успешный парольный вход](../images/LOCAL-L1/25_dashboard-rule100103.png)
*Рисунок 21 — Правило 100103: успешный парольный вход.*
**Результат и оценка:** Wazuh Manager зарегистрировал Accepted password уровня 5.
#### 22. Правило 100104: изменение authorized_keys
![Правило 100104: изменение authorized_keys](../images/LOCAL-L1/35_dashboard-rule100104-file.png)
*Рисунок 22 — Правило 100104: изменение authorized_keys.*
**Результат и оценка:** Уровень 9, в данных audit.file.name путь к authorized_keys.
#### 23. Правило 100105: вход по SSH-ключу
![Правило 100105: вход по SSH-ключу](../images/LOCAL-L1/38_dashboard-rule100105.png)
*Рисунок 23 — Правило 100105: вход по SSH-ключу.*
**Результат и оценка:** Уровень 6, источник journald и Accepted publickey.
## 9. Разработка трёх правил временной корреляции 100106–100108
**Зачем:** отдельные признаки не равны многоэтапному инциденту. Нужна связь текущего события с ранее сработавшим пользовательским правилом в ограниченном временном окне. Сумма ID в одном `<if_sid>` сама по себе **не означает логическое И**.
| Правило | Что должно быть раньше | Какое событие текущее | Ограничение |
|---|---|---|---|
| `100106` (12) | `100102` (подтверждённый перебор) | `100103` (Accepted password) | Один `srcip`, 300 с |
| `100107` (13) | `100106` | `100104` (auditd пишет authorized_keys) | Один агент, `audit.auid=1000`, конкретный путь, 300 с |
| `100108` (15) | `100107` | `100105` (Accepted publickey) | Один агент, пользователь lab-5-linux-ep, 300 с |
**Оговорка по корреляции:** в апробации использовались пары `if_sid`/`if_matched_sid` и `frequency`/`timeframe`. Проверяется последовательность **обработки** на одном агенте, а не строгая привязка всех действий к одному SSH-сеансу. У auditd отсутствует `srcip` клиента. Вывод должен звучать «возможная компрометация и закрепление», а не «математически доказано, что один атакующий выполнил все действия».
### 9.1 Создание XML корреляции через терминал
**Готовые правила:** два XML-файла для корреляции. Правило `100108` использует `<user>` для сопоставления пользователя.
```bash
sudo tee /var/ossec/etc/rules/100106-local-l1a-correlation.xml > /dev/null <<'EOF_COR1'
<group name="local_l1a,">

  <rule id="100106" level="12" timeframe="300">
    <if_sid>100103</if_sid>
    <if_matched_sid>100102</if_matched_sid>
    <same_srcip />
    <description>LOCAL-L1: Successful SSH password login after brute-force</description>
    <mitre>
      <id>T1110.001</id>
      <id>T1078</id>
    </mitre>
  </rule>

</group>
EOF_COR1
```
```bash
sudo tee /var/ossec/etc/rules/100107-local-l1a-final.xml > /dev/null <<'EOF_COR2'
<group name="local_l1a,">

  <rule id="100107" level="13" frequency="2" timeframe="300">
    <if_sid>100104</if_sid>
    <if_matched_sid>100106</if_matched_sid>
    <field name="audit.auid">^1000$</field>
    <field name="audit.file.name" type="pcre2">^/home/lab-5-linux-ep/\.ssh/authorized_keys$</field>
    <description>LOCAL-L1: SSH keys modified after suspicious password login</description>
    <mitre>
      <id>T1078</id>
      <id>T1098.004</id>
    </mitre>
  </rule>

  <rule id="100108" level="15" frequency="2" timeframe="300">
    <if_sid>100105</if_sid>
    <if_matched_sid>100107</if_matched_sid>
    <user type="pcre2">^lab-5-linux-ep$</user>
    <description>LOCAL-L1: Possible SSH account compromise and persistence</description>
    <mitre>
      <id>T1110.001</id>
      <id>T1078</id>
      <id>T1098.004</id>
    </mitre>
  </rule>

</group>
EOF_COR2
```
```bash
sudo /var/ossec/bin/wazuh-analysisd -t
# Если не получено ошибок, при тесте на реальном потоке:
sudo systemctl restart wazuh-manager
sudo systemctl is-active wazuh-manager
```
#### 24. XML корреляционных правил и проверка синтаксиса
*Рисунок 24 — XML корреляционных правил и проверка синтаксиса.*

**Доказательство:** фактический результат приведён в таблице/журнале выше; отдельный кадр не предоставлен.
**Результат и оценка:** Все три правила присутствуют; analysisd -t завершился с кодом 0.
## 10. Один положительный тест корреляции
**Цель:** проверить полную цепочку из восьми событий: пять отказов SSH → успешный вход по паролю → изменение `authorized_keys` → вход по ключу. Только этот положительный тест обязателен.

### 10.1 Подготовка входных событий из реальных журналов
**ВМ `lab-5-wazuh-server`:** после того как пользовательские базовые правила сформировали реальные `alerts.json`, создайте тестовый поток на основе **своих** событий. Файл будет содержать 5×Failed, 1×Accepted password, 1×auditd, 1×Accepted publickey. Это образцы, а не новая атака.
```bash
# ВМ: lab-5-wazuh-server. Выполняйте после получения собственных оповещений 100101/103/104/105.
sudo python3 - <<'PY_LOGS' > /tmp/local-l1a-full-sequence.log
import json
required = ('100101','100103','100104','100105')
samples = {}
with open('/var/ossec/logs/alerts/alerts.json', encoding='utf-8', errors='replace') as f:
    for line in f:
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        rule_id = str(event.get('rule', {}).get('id', ''))
        agent = event.get('agent', {}).get('name', '')
        if rule_id in required and agent == 'lab-5-linux-ep':
            samples[rule_id] = event.get('full_log', '')
missing = set(required) - set(samples)
if missing:
    raise SystemExit(f'Нет образцов событий для правил: {sorted(missing)}')
for _ in range(5):
    print(samples['100101'].replace('\n',' ').strip())
for rule_id in ('100103','100104','100105'):
    print(samples[rule_id].replace('\n',' ').strip())
PY_LOGS
wc -l /tmp/local-l1a-full-sequence.log
sudo /var/ossec/bin/wazuh-logtest \
  < /tmp/local-l1a-full-sequence.log
```
**Примечание:** если из архива выбраны разные реальные сеансы, исходные временные метки могут быть не по порядку; Logtest исследует последовательность **подачи**, и лишь последующий реальный прогон подтверждает работу временного окна на живых событиях.
**Положительный Logtest:** Сработали `100106`, затем `100107`, затем `100108` (level 15, MITRE T1110.001/T1078/T1098.004).
#### 25. Logtest: полная корреляция
![Logtest: полная корреляция](../images/LOCAL-L1/40_logtest-rule100106.png)
*Рисунок 25 — Logtest: полная корреляция.*
**Результат и оценка:** Положительная последовательность подтверждена текстовыми протоколами Logtest; этот кадр показывает промежуточный 100106.
## 11. Контрольный реальный прогон и оповещения Wazuh
**Назначение:** убедиться, что правила работают на событиях от Wazuh Agent и индексируются, а не существуют только в Logtest. Выполнять после успешных тестов и с разрешения преподавателя. На повторном прогоне создавайте **новый ключ**, чтобы изменение authorized_keys было реальным.
**ВМ `lab-5-wazuh-server`:**
```bash
sudo /var/ossec/bin/wazuh-analysisd -t &&  sudo systemctl restart wazuh-manager &&  sudo systemctl is-active wazuh-manager
```
**ВМ `lab-5-attack`:**
```bash
ssh-keygen -t ed25519 -f "$HOME/.ssh/lab5_local_l1a_final"   -N '' -C 'LOCAL-L1-FINAL' 
```
Если файл существует, выберите другой суффикс в команде генерации и во всех следующих командах. Затем подряд, без длительных пауз, выполните:
```bash
# ВМ: lab-5-attack (Kali Linux). Правильный пароль вводится только интерактивно.
hydra -l lab-5-linux-ep -P "$HOME/local-l1a-passwords.txt" \
  -s 22 -t 1 -W 2 -V ssh://192.168.60.10
ssh -o PubkeyAuthentication=no -o PreferredAuthentications=password \
  lab-5-linux-ep@192.168.60.10 'whoami; hostname'
ssh -o PubkeyAuthentication=no -o PreferredAuthentications=password \
  lab-5-linux-ep@192.168.60.10 \
  'umask 077; cat >> ~/.ssh/authorized_keys' \
  < "$HOME/.ssh/lab5_local_l1a_final.pub"
ssh -i "$HOME/.ssh/lab5_local_l1a_final" \
  -o IdentitiesOnly=yes -o PasswordAuthentication=no \
  lab-5-linux-ep@192.168.60.10 'whoami; hostname' 
```
**ВМ `lab-5-wazuh-server`:**
```bash
sudo grep -E 'Rule: 100106|Rule: 100107|Rule: 100108'   /var/ossec/logs/alerts/alerts.log | tail -n 12
```
**Финальный результат:** На живом потоке сформированы `100106` level 12, `100107` level 13, `100108` level 15, все видны в Dashboard в одном периоде эксперимента.
#### 27. Финальный прогон из четырёх действий
![Финальный прогон из четырёх действий](../images/LOCAL-L1/45_final-four-actions.png)
*Рисунок 27 — Финальный прогон из четырёх действий.*
**Результат и оценка:** Сделаны Hydra → Accepted password → добавление ключа → publickey SSH.
#### 28. Оповещения 100106, 100107, 100108 на сервере
![Оповещения 100106, 100107, 100108 на сервере](../images/LOCAL-L1/46_final-correlation-alerts-console.png)
*Рисунок 28 — Оповещения 100106, 100107, 100108 на сервере.*
**Результат и оценка:** Три корреляционных события реально сформированы.
## 12. Wazuh Dashboard — обязательные изображения результатов
**На ВМ Kali в Firefox:** `https://192.168.60.30/` → **Threat Hunting → Events** → выберите интервал эксперимента → фильтруйте по `rule.id` (при необходимости также `agent.name=lab-5-linux-ep`). В раскрытом документе проверьте `rule.id`, `rule.level`, `agent.name`, `full_log`, MITRE и, для SSH, `data.srcip`; для auditd — `data.audit.key`, `data.audit.file.name`, `data.audit.auid`.
**Для отчёта недостаточно** лишь `wazuh-logtest`. Нужны настоящие события в Threat Hunting. Изображения подготовительных атак могут быть типовыми, но скриншоты собственных правил, Phase 3 и их работы студент создаёт самостоятельно.
#### 29. Финальная цепочка событий в Dashboard
![Финальная цепочка событий в Dashboard](../images/LOCAL-L1/47_final-correlation-dashboard.png)
*Рисунок 29 — Финальная цепочка событий в Dashboard.*
**Результат и оценка:** Все три правила 100106, 100107 и 100108 присутствовали; последнее уровня 15.
#### 30. Итоговое событие 100108 уровня 15
![Итоговое событие 100108 уровня 15](../images/LOCAL-L1/47_final-correlation-dashboard.png)
*Рисунок 30 — Итоговое событие 100108 уровня 15.*
**Результат и оценка:** В итоговой таблице виден ID 100108 и уровень 15.
#### 31. Подробности итогового события 100108
*Рисунок 31 — Подробности итогового события 100108.*

**Доказательство:** фактический результат приведён в таблице/журнале выше; отдельный кадр не предоставлен.
**Результат и оценка:** Отдельного раскрытого окна 100108 в предоставленном архиве нет; уровни и MITRE подтверждены Logtest и таблицей финальных событий. Изображение не подменялось.
**Таблица результатов SIEM (заполняется здесь):**
| ID | Назначение | Уровень | Фактический результат |
|---|---|---|---|
| `100101` | Один Failed password | 5 | Сработало, подтверждено на стенде |
| `100102` | Пороговый Brute Force | 10 | Сработало, подтверждено на стенде |
| `100103` | Accepted password | 5 | Сработало, подтверждено на стенде |
| `100104` | Изменение authorized_keys | 9 | Сработало, подтверждено на стенде |
| `100105` | Accepted publickey | 6 | Сработало, подтверждено на стенде |
| `100106` | Brute Force → парольный вход | 12 | Сработало, подтверждено на стенде |
| `100107` | Вход → auditd изменение | 13 | Сработало, подтверждено на стенде |
| `100108` | auditd изменение → вход по ключу | 15 | Сработало, подтверждено на стенде |
## 13. Анализ и вывод (часть отчёта)
### 13.1 Интерпретация MITRE ATT&CK
| Этап | Техника | Обоснование |
|---|---|---|
| Подбор пароля | `T1110.001` | Пять неуспешных попыток подтверждены серверными сообщениями Failed password. |
| Использование учётной записи | `T1078` | Успешная парольная и затем ключевая авторизация подтверждена Accepted ... |
| Закрепление через SSH-ключ | `T1098.004` | Локальное добавление ключа в authorized_keys подтверждено PATH/SYSCALL auditd. |
### 13.2 Общий вывод
**Вывод:** на автономном стенде LOCAL-L1 штатные декодеры Wazuh и самостоятельно определённые локальные правила анализировали две группы источников: SSH-события `sshd-session` из journald и операции над файлом `authorized_keys` из auditd. Созданы и проверены восемь пользовательских правил, включая итоговую тревогу `100108` уровня 15. Положительный Logtest был подтверждён, затем та же цепочка подтверждена реальными оповещениями и итоговым Dashboard. Результат доказывает работоспособность временной корреляции локальных событий, но не гарантирует строгую причинно-следственную атрибуцию всех действий одному удалённому SSH-сеансу.
## 14. Диагностика и восстановление стенда
| Симптом | Что проверить |
|---|---|
| SSH-события не видны при `journalctl -t sshd` | Используйте `journalctl -t sshd-session` |
| `journalctl --since` ничего не показывает | Синхронизация времени всех ВМ |
| Agent `active`, но в Manager `Disconnected` | Менеджер, `ossec.conf`, адрес 192.168.60.30, порты 1514/1515, журнал агента |
| `grep` пишет `binary file matches` | Используйте `grep -a` |
| Нет `100104` | Проверьте auditctl watch, logcollector, SYSCALL + PATH и audit.key |
| Нет `100102` после Hydra | Посчитать именно `Failed password`, а не TCP-соединения |
| Нет событий в Dashboard при наличии в alerts | Проверить время, Filebeat, Indexer, фильтр Threat Hunting |
| Wazuh: `Invalid option dstuser` | Использовать допустимое `<user>` вместо XML-тега `<dstuser>` |
**Очистка:** предпочтительно восстановить снапшот. При ручной очистке предварительно сохраните копию `authorized_keys`, удаляйте только публичные ключи с меткой `LOCAL-L1-*`, не чужие записи; временное watch удаляйте только если оно создано в этой лабораторной. Для следующего студента возвращайте образ с **пустыми заданиями для правил** и без заранее настроенных источников, если цель — самостоятельная настройка.
**Итоговая проверка перед сдачей:** документ содержит свои XML-правила, фактические журналы, сравнительную таблицу 8 правил, MITRE, скриншоты Dashboard и вывод. Ни один пароль или приватный ключ не включён.


---

[К оглавлению](../README.md) · [Варианты](../common/variants_1_18.md) · [Стенд](../common/stand_preparation_IDS_IPS_SIEM.md) · [Правила Wazuh](../guides/wazuh_rules_guide.md)

# LOCAL-L3 — SSH brute force, успешный вход и закрепление через systemd

[К оглавлению](../README.md) · [Варианты](../common/variants_1_18.md) · [Стенд](../common/stand_preparation_IDS_IPS_SIEM.md) · [Правила Wazuh](../guides/wazuh_rules_guide.md)

> **Статус доказательств.** Скриншоты и фактические результаты относятся к исходным прогонам LAB-5. Команды захвата адаптированы к определению интерфейса по IP. Повторная проверка этих редакций на VirtualBox не выполнялась; имена интерфейсов на исторических кадрах могут отличаться. Реконструированные сигнатуры, если так обозначены в исходном тексте, требуют проверки при воспроизведении.

> **Лабораторная работа IDS/IPS + SIEM · Linux · НИУ МИЭТ**  
> **Вариант:** `LOCAL-L3` · **Редакция:** 1.0, 04.11.2026  
> **Версия:** преподавательская — эталонные команды, XML, результаты испытаний и реальные скриншоты.

## 1. Цель и логика сценария

Исследовать возможности Wazuh SIEM при обнаружении **последовательности действий**:

1. Разведка доступности SSH на целевом Linux.
2. Не менее пяти неуспешных парольных попыток с одного IP (SSH brute force).
3. Успешная парольная аутентификация **с того же IP**.
4. Создание **любой новой службы с расширением `.service` непосредственно в `/etc/systemd/system/`** после успешного входа.
5. Дополнительное наблюдение за запуском учебной службы.

Разрабатываются индивидуальные XML-правила `100301–100307`, включая конечную корреляцию `100306` (Level 14). Обнаружение основано на `journald`, `auditd` и пользовательском декодере Wazuh. В этом варианте Suricata не используется: сетевой трафик сам по себе не сообщает об изменении локальной конфигурации systemd.

Проводятся **два прогона**: первый формирует настоящие исходные журналы для изучения декодирования; второй после создания правил подтверждает появление живых событий в `alerts.json` и Dashboard. Все действия допускаются только на собственном изолированном учебном стенде. Штатные декодеры Wazuh сохраняются; штатные правила обнаружения в этом стенде отключены.

## 2. Стенд и границы наблюдения

| ВМ | Назначение | Адрес |
|---|---|---|
| `lab-5-attack` | Kali Linux: Nmap, Hydra, SSH, браузер | `192.168.50.10` |
| `lab-5-router` | Маршрутизация учебных сегментов | `192.168.50.1`, `192.168.60.1` |
| `lab-5-linux-ep` | Debian 13: OpenSSH, systemd, auditd, агент Wazuh | `192.168.60.10` |
| `lab-5-wazuh-server` | Ubuntu 24.04, Wazuh 4.14.9 Manager / Dashboard | `192.168.60.30` |

Поток: `Kali → router → Linux Endpoint → Wazuh Agent → Wazuh Manager → Dashboard`. Адрес `192.168.50.10` в полях `srcip` — IP атакующего; адрес `192.168.60.10` — IP цели. На Kali используется действующий пароль **только для успешного входа после серии заведомо неверных попыток**. Пароль в отчёт не записывается.

Для чистого запуска можно восстановить заранее согласованный снимок `lab5-pre-attacks-v1` **до** начала испытаний. Не откатывать ВМ между действиями одной цепочки и не очищать системные журналы. Подпись `ВМ:` перед блоком команд обязательна.

## 3. Подключение Linux-агента и источников

### 3.1 Указать менеджер в конфигурации агента

**ВМ: `lab-5-linux-ep`**

```bash
# Сохранить исходную конфигурацию и изменить только адрес менеджера.
sudo cp -an /var/ossec/etc/ossec.conf /var/ossec/etc/ossec.conf.bak-local-l3a
sudo sed -i '/<client>/,/<\/client>/s|<address>[^<]*</address>|<address>192.168.60.30</address>|' \
  /var/ossec/etc/ossec.conf
sudo systemctl restart wazuh-agent
```

Адрес должен находиться внутри секции `<client><server>`. Не заменять `ossec.conf` целиком, не создавать новую регистрацию агента, если она уже есть. В приведённой конфигурации используется `<address>192.168.60.30</address>`.

**Рисунок 01 — Адрес Wazuh Manager в `ossec.conf` Linux Endpoint.**

![Адрес менеджера в конфигурации агента](../images/LOCAL-L3/01-agent-config.png)

**ВМ: `lab-5-wazuh-server`**

```bash
sudo /var/ossec/bin/agent_control -l
```

В апробации агент `lab-5-linux-ep` получил статус **Active**.

**Рисунок 02 — Активный агент Linux в Wazuh Manager.**

![Активный агент](../images/LOCAL-L3/02-agent-connected.png)

### 3.2 Источники и правила auditd

**ВМ: `lab-5-linux-ep`**. В `/var/ossec/etc/ossec.conf` внутри `<ossec_config>` должны существовать два отдельных источника:

```xml
<localfile>
  <log_format>journald</log_format>
  <location>journald</location>
</localfile>
<localfile>
  <log_format>audit</log_format>
  <location>/var/log/audit/audit.log</location>
</localfile>
```

Добавлять их повторно не надо, если они уже есть. Проверка:

```bash
sudo grep -A 3 -E '<log_format>(journald|audit)</log_format>' /var/ossec/etc/ossec.conf
sudo auditctl -l | grep 'lab5_l3_'
```

Если правил аудита ещё нет, настраиваем отслеживание создания/изменения файлов юнитов и исполнения `systemctl`:

```bash
# Только при отсутствии соответствующих правил auditctl -l.
sudo auditctl -a always,exit \
  -F arch=b64 \
  -F dir=/etc/systemd/system \
  -F perm=wa \
  -k lab5_l3_systemd

sudo auditctl -w /usr/bin/systemctl -p x -k lab5_l3_systemctl
```

`-F dir` задаёт дерево объектов; `-F perm=wa` фиксирует запись и изменение атрибутов; `-k` помечает события для `ausearch`. Если `auditctl` выводит `Rule exists`, правило уже существует, повторять добавление не требуется. Правила, добавленные командой `auditctl`, без отдельного сохранения могут исчезнуть после перезапуска гостевой ОС.

**Рисунок 03 — Правила auditd для каталогов systemd и команды systemctl.**

![Правила auditd](../images/LOCAL-L3/03-audit-rules.png)

## 4. Первый эксперимент: действия атакующего

### 4.1 Разведка SSH

**ВМ: `lab-5-attack`**

```bash
sudo nmap -sS -sV -Pn -p 22 192.168.60.10
```

Фактически обнаружено: `22/tcp open ssh`, OpenSSH `10.0p2` (Debian). Опция `-Pn` не запускает отдельное обнаружение хоста; `-sV` определяет службу, `-sS` использует SYN-сканирование.

**Рисунок 04 — Результат Nmap для SSH-порта цели.**

![Разведка SSH](../images/LOCAL-L3/04-nmap-ssh.png)

### 4.2 Ограниченный перебор заведомо неправильных паролей

**ВМ: `lab-5-attack`**

```bash
# Учебный словарь из шести заведомо неверных значений.
printf '%s\n' \
  'Lab5Wrong01!' \
  'Lab5Wrong02!' \
  'Lab5Wrong03!' \
  'Lab5Wrong04!' \
  'Lab5Wrong05!' \
  'Lab5Wrong06!' \
  > /tmp/lab5-l3-passwords.txt
chmod 600 /tmp/lab5-l3-passwords.txt

hydra -l lab-5-linux-ep \
  -P /tmp/lab5-l3-passwords.txt \
  -t 2 -V \
  ssh://192.168.60.10
```

`-l` — целевой пользователь, `-P` — небольшой словарь, `-t 2` — две параллельные задачи, `-V` — вывод каждой попытки. Ожидаются ошибки аутентификации, а не подбор реального пароля. Скриншот первого прогона фиксирует команду; итоговые события подтверждаются позднее журналом `journald`.

**Рисунок 05 — Подготовка словаря и команда Hydra для первого прогона.**

![Первый запуск Hydra](../images/LOCAL-L3/05-hydra-first.png)

### 4.3 Успешный вход по настоящему паролю

**ВМ: `lab-5-attack`**

```bash
ssh \
  -o PreferredAuthentications=password \
  -o PubkeyAuthentication=no \
  lab-5-linux-ep@192.168.60.10
```

Ввести действующий пароль вручную. Все последующие команды создания службы выполняются **уже внутри этой SSH-сессии на `lab-5-linux-ep`**, а не на Wazuh Server. В апробации вход с `192.168.50.10` был успешным.

**Рисунок 06 — Успешный парольный SSH-вход с Kali.**

![Успешная SSH-аутентификация](../images/LOCAL-L3/06-ssh-password-first.png)

### 4.4 Создание и выполнение учебной службы systemd

**ВМ: `lab-5-linux-ep` через SSH**

```bash
sudo tee /etc/systemd/system/lab5-local-l3.service >/dev/null <<'EOF'
[Unit]
Description=LOCAL-L3 Training Persistence Service
After=network.target

[Service]
Type=oneshot
ExecStart=/usr/bin/logger -t lab5-local-l3 "LOCAL-L3 training service executed"
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable lab5-local-l3.service
sudo systemctl start lab5-local-l3.service
systemctl status lab5-local-l3.service --no-pager -l
```

`RemainAfterExit=yes` сохраняет состояние `active (exited)` после однократного успешного запуска. Команда `/usr/bin/logger` лишь создаёт безопасную запись журнала и не выполняет сторонних действий. Команда `systemctl enable` создаёт ссылку в `multi-user.target.wants` для автозапуска. Служба не является вредоносным кодом: это управляемый маркер учебной техники закрепления.

**Рисунок 07 — Содержимое созданного `lab5-local-l3.service`.**

![Конфигурация учебной systemd-службы](../images/LOCAL-L3/07-systemd-unit-first.png)

**Рисунок 08 — Состояние `enabled`, `active (exited)` после запуска.**

![Состояние созданной службы](../images/LOCAL-L3/08-systemd-active-first.png)

## 5. Исследование реальных событий Linux

### 5.1 SSH-сообщения из journald

**ВМ: `lab-5-linux-ep`**

```bash
sudo journalctl --since '-30 minutes' --no-pager \
  | grep -E 'Failed password|Accepted password' \
  | tail -n 20
```

В журнале наблюдались следующие сообщения `sshd-session` (выписки из первого эксперимента):

```text
Nov 04 15:17:33 lab-5-linux-ep sshd-session[3805]: Failed password for lab-5-linux-ep from 192.168.50.10 port 55306 ssh2
Nov 04 15:17:33 lab-5-linux-ep sshd-session[3806]: Failed password for lab-5-linux-ep from 192.168.50.10 port 55304 ssh2
Nov 04 15:17:38 lab-5-linux-ep sshd-session[3805]: Failed password for lab-5-linux-ep from 192.168.50.10 port 55306 ssh2
Nov 04 15:17:38 lab-5-linux-ep sshd-session[3806]: Failed password for lab-5-linux-ep from 192.168.50.10 port 55304 ssh2
Nov 04 15:17:40 lab-5-linux-ep sshd-session[3806]: Failed password for lab-5-linux-ep from 192.168.50.10 port 55304 ssh2
Nov 04 15:17:41 lab-5-linux-ep sshd-session[3805]: Failed password for lab-5-linux-ep from 192.168.50.10 port 55306 ssh2
Nov 04 15:19:01 lab-5-linux-ep sshd-session[4793]: Accepted password for lab-5-linux-ep from 192.168.50.10 port 39584 ssh2
```

В исходных логах также был отдельный **случайный SSH-вход с адреса `192.168.60.10`** на саму цель; он не относится к атаке Kali и не используется для корреляции. Порт клиента может меняться; признак связывания для SSH-стадий — именно `srcip`.

**Рисунок 09 — Неудачные и успешные SSH-аутентификации в journald.**

![Журнал SSH-аутентификации](../images/LOCAL-L3/09-journald-ssh.png)

### 5.2 Создание службы: auditd

```bash
# ВМ: lab-5-linux-ep.
sudo ausearch -k lab5_l3_systemd -ts today --raw \
  | grep -E '^type=(SYSCALL|CWD|PATH)' \
  | tail -n 30

# При необходимости показать все записи одного события по ID.
sudo ausearch -a 692 --raw | grep -E '^type=(SYSCALL|CWD|PATH)'
```

Фактический набор событий `audit(1793823549.904:692)`:

```text
type=SYSCALL ... syscall=257 success=yes ... auid=1000 uid=0 ... comm="tee" exe="/usr/bin/tee" ... key="lab5_l3_systemd"
type=CWD msg=audit(1793823549.904:692): cwd="/home/lab-5-linux-ep"
type=PATH msg=audit(1793823549.904:692): item=1 name="/etc/systemd/system/lab5-local-l3.service" inode=1044775 dev=fe:01 mode=0100644 ouid=0 ogid=0 ... nametype=CREATE ...
```

Здесь `comm="tee"` означает, что файл записан программой `tee`; `auid=1000` — первоначальная идентичность вошедшего пользователя, `uid=0` — выполнение операции от `root` через `sudo`; `nametype=CREATE` — новый файловый объект. Объединённое событие `SYSCALL+CWD+PATH` при доставке агентом может декодироваться иначе, чем отдельно взятая строка `PATH`.

**Рисунок 10 — Запись auditd о создании файла в каталоге systemd.**

![Auditd событие создания службы](../images/LOCAL-L3/10-auditd-service-create.png)

### 5.3 Исполнение учебной службы: journald

```bash
# ВМ: lab-5-linux-ep.
sudo journalctl -t lab5-local-l3 --no-pager -n 10
```

Получено:

```text
Nov 04 15:19:20 lab-5-linux-ep lab5-local-l3[4998]: LOCAL-L3 training service executed
```

Запись относится к **запуску**, но требуемый финальный детектор должен реагировать раньше — на **создание** любой подходящей службы после SSH-цепочки.

**Рисунок 11 — Сообщение, сформированное logger при запуске службы.**

![Сообщение учебной службы](../images/LOCAL-L3/11-journald-service.png)

## 6. Нормализация событий Wazuh

**ВМ: `lab-5-wazuh-server`**. Сначала изучаются реальные сообщения в `wazuh-logtest`, без предположений об именах декодеров и полей.

```bash
sudo /var/ossec/bin/wazuh-logtest
```

Вводить по одному целому сообщению `Failed password`, `Accepted password`, `PATH` и `SYSCALL+CWD+PATH`; завершать `Ctrl+C`. Для синтетического воспроизведения на конкретных данных допустимо `printf '%s\n' '...реальная строка...' | sudo /var/ossec/bin/wazuh-logtest`.

Фактически полученные поля:

| Сообщение | Декодер (Phase 2) | Поля |
|---|---|---|
| Неудачный SSH-вход | `sshd` | `dstuser`, `srcip`, `srcport` |
| Успешный SSH-вход | `sshd` | `dstuser`, `srcip`, `srcport` |
| Один `type=PATH` | `auditd` | `audit.directory.name`, `audit.type=PATH`, `audit.id` |
| Объединённый `SYSCALL+CWD+PATH` | `auditd` | `audit.file.name`, `audit.key`, `audit.command`, `audit.cwd`, `audit.type=SYSCALL` |
| `logger -t lab5-local-l3` до добавления декодера | нет подходящего декодера | Phase 1 видит `program_name=lab5-local-l3` |
| Та же запись после добавления собственного декодера | `lab5-local-l3-logger` | имя декодера; исходный текст доступен для правила `<match>` |

**Рисунок 12 — Стандартный декодер `sshd` для неудачной попытки.**

![Phase 2 для Failed password](../images/LOCAL-L3/12-logtest-ssh-failed.png)

**Рисунок 13 — Стандартный декодер `sshd` для успешного входа.**

![Phase 2 для Accepted password](../images/LOCAL-L3/13-logtest-ssh-success.png)

**Рисунок 14 — Проверка объединённого auditd-события.**

![Ввод составного auditd события](../images/LOCAL-L3/14-logtest-audit-input.png)

**Рисунок 15 — Декодирование `audit.file.name` и базового правила о службе.**

![Декодирование SYSCALL PATH](../images/LOCAL-L3/15-logtest-audit-fields.png)

### 6.1 Пользовательский декодер учебного logger

Отдельное сообщение `lab5-local-l3[...]` не сопоставлялось ни с одним штатным декодером; создан **готовый пользовательский декодер**. Его включают **и в преподавательскую, и в студенческую методику**; студенту предстоит самостоятельно написать правила, но не этот декодер.

```bash
# ВМ: lab-5-wazuh-server.
sudo tee /var/ossec/etc/decoders/local_l3_decoder.xml >/dev/null <<'EOF'
<decoder name="lab5-local-l3-logger">
  <program_name>^lab5-local-l3$</program_name>
</decoder>
EOF

sudo /var/ossec/bin/wazuh-analysisd -t
sudo systemctl restart wazuh-manager
```

**Рисунок 16 — Файл собственного декодера учебной службы.**

![Custom decoder](../images/LOCAL-L3/16-custom-decoder.png)

```bash
# ВМ: lab-5-wazuh-server.
printf '%s\n' \
'Nov 04 15:19:20 lab-5-linux-ep lab5-local-l3[4998]: LOCAL-L3 training service executed' \
| sudo /var/ossec/bin/wazuh-logtest
```

Наблюдение после установки: `Phase 2: name='lab5-local-l3-logger'`; после написания правил соответствующая запись попала под `100305`.

**Рисунок 17 — Проверка декодера и правила на событии выполнения службы.**

![Logtest custom decoder](../images/LOCAL-L3/17-custom-decoder-test.png)

## 7. Разработка собственных правил Wazuh

### 7.1 Требования к семи правилам

| ID | Level | Условие | MITRE ATT&CK |
|---|---:|---|---|
| `100301` | 5 | Отдельная неудачная парольная SSH-аутентификация пользователя | T1110.001 |
| `100302` | 10 | Пять событий `100301` за 120 секунд с одного `srcip` | T1110.001 |
| `100303` | 6 | Отдельный успешный SSH-вход по паролю | T1078 |
| `100307` | 12 | `100303` после `100302` за 300 секунд, с тем же `srcip` | T1110.001, T1078 |
| `100304` | 8 | `auditd` сообщает о `nametype=CREATE` произвольного `.service` в `/etc/systemd/system/` | T1543.002 |
| `100305` | 7 | Сообщение учебного `logger` о выполнении службы | T1543.002 |
| **`100306`** | **14** | **`100304` после `100307` в течение 600 секунд** | **T1110.001, T1078, T1543.002** |

`100305` **не является условием** итоговой корреляции. Название службы не должно быть зашито в `100304` и `100306`. Адрес IP проверяется между *двумя SSH-этапами* (`100302` и `100303`), а итоговая корреляция связывает появление службы с предшествующим тревожным SSH-входом **по агенту и ограниченному времени**, поскольку в `auditd PATH` нет поля `srcip`.

### 7.2 Проверенный XML

**ВМ: `lab-5-wazuh-server`**

```bash
sudo tee /var/ossec/etc/rules/local_l3_rules.xml >/dev/null <<'EOF'
<group name="local_l3a,">
  <rule id="100301" level="5">
    <decoded_as>sshd</decoded_as>
    <match>Failed password for lab-5-linux-ep from </match>
    <description>LOCAL-L3: SSH password failure from $(srcip)</description>
    <mitre><id>T1110.001</id></mitre>
  </rule>

  <rule id="100302" level="10" frequency="5" timeframe="120">
    <if_matched_sid>100301</if_matched_sid>
    <same_srcip />
    <description>LOCAL-L3: SSH brute force from $(srcip)</description>
    <mitre><id>T1110.001</id></mitre>
  </rule>

  <rule id="100303" level="6">
    <decoded_as>sshd</decoded_as>
    <match>Accepted password for lab-5-linux-ep from </match>
    <description>LOCAL-L3: Successful SSH login from $(srcip)</description>
    <mitre><id>T1078</id></mitre>
  </rule>

  <rule id="100307" level="12" frequency="2" timeframe="300">
    <if_sid>100303</if_sid>
    <if_matched_sid>100302</if_matched_sid>
    <same_srcip />
    <description>LOCAL-L3: Successful SSH login after brute force from $(srcip)</description>
    <mitre><id>T1110.001</id><id>T1078</id></mitre>
  </rule>

  <rule id="100304" level="8">
    <decoded_as>auditd</decoded_as>
    <match type="pcre2">name="/etc/systemd/system/[^"/]+\.service".*nametype=CREATE\b</match>
    <description>LOCAL-L3: New systemd service created</description>
    <mitre><id>T1543.002</id></mitre>
  </rule>

  <rule id="100305" level="7">
    <decoded_as>lab5-local-l3-logger</decoded_as>
    <match>LOCAL-L3 training service executed</match>
    <description>LOCAL-L3: Training systemd service executed</description>
    <mitre><id>T1543.002</id></mitre>
  </rule>

  <rule id="100306" level="14" frequency="2" timeframe="600">
    <if_sid>100304</if_sid>
    <if_matched_sid>100307</if_matched_sid>
    <description>LOCAL-L3: Systemd persistence after SSH brute force and successful login</description>
    <mitre><id>T1110.001</id><id>T1078</id><id>T1543.002</id></mitre>
  </rule>
</group>
EOF

sudo /var/ossec/bin/wazuh-analysisd -t
sudo systemctl restart wazuh-manager
```

Пустой вывод `wazuh-analysisd -t` при нулевом коде возврата означает успешную проверку синтаксиса. Перезапускать менеджер **только после** успешной проверки. Для создания файлов использовать `sudo tee ... <<'EOF'`, чтобы команды одинаково работали в терминале и не зависели от прав пользовательской оболочки.

## 8. Тесты детектирования в Wazuh Logtest

**ВМ: `lab-5-wazuh-server`**. Выполните один положительный тест полной цепочки в отдельном `wazuh-logtest`. Он проверяет декодеры и правила, но сам по себе **не создаёт** живые оповещения в Dashboard.

### Положительный тест всей последовательности

```bash
printf '%s\n' \
'Nov 04 15:17:33 lab-5-linux-ep sshd-session[3805]: Failed password for lab-5-linux-ep from 192.168.50.10 port 55306 ssh2' \
'Nov 04 15:17:33 lab-5-linux-ep sshd-session[3806]: Failed password for lab-5-linux-ep from 192.168.50.10 port 55304 ssh2' \
'Nov 04 15:17:38 lab-5-linux-ep sshd-session[3805]: Failed password for lab-5-linux-ep from 192.168.50.10 port 55306 ssh2' \
'Nov 04 15:17:38 lab-5-linux-ep sshd-session[3806]: Failed password for lab-5-linux-ep from 192.168.50.10 port 55304 ssh2' \
'Nov 04 15:17:40 lab-5-linux-ep sshd-session[3806]: Failed password for lab-5-linux-ep from 192.168.50.10 port 55304 ssh2' \
'Nov 04 15:17:41 lab-5-linux-ep sshd-session[3805]: Failed password for lab-5-linux-ep from 192.168.50.10 port 55306 ssh2' \
'Nov 04 15:19:01 lab-5-linux-ep sshd-session[4793]: Accepted password for lab-5-linux-ep from 192.168.50.10 port 39584 ssh2' \
'type=PATH msg=audit(1793823549.904:692): item=1 name="/etc/systemd/system/other-training.service" inode=1044775 dev=fe:01 mode=0100644 ouid=0 ogid=0 rdev=00:00 nametype=CREATE cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 cap_frootid=0' \
| sudo /var/ossec/bin/wazuh-logtest
```

**Зафиксировано:** `100301` (несколько одиночных неудач), `100302` (пятая попытка, Level 10), `100307` (вход после брутфорса, Level 12), **`100306` (создание файла `other-training.service`, Level 14)**. Это доказывает, что детектор не привязан к имени `lab5-local-l3.service`.

У результата Phase 3 на событии создания может выводиться `100306` вместо отдельного `100304`: дочернее правило корреляции подменяет видимое оповещение по тому же событию. Аналогично `100307` подменяет базовое `100303`.

## 9. Второй эксперимент: реальная атака после загрузки правил

После `wazuh-analysisd -t` и `systemctl restart wazuh-manager` повторяем настоящую атаку, чтобы Wazuh Agent передал **новые события**. Уже существовавший файл `lab5-local-l3.service` оставляем на месте и создаём **новую** учебную службу с другим именем `lab5-local-l3-retest.service` — это исключает путаницу между `nametype=CREATE` и повторной записью в существующий файл.

### 9.1 Повторные ошибки и успешный вход

**ВМ: `lab-5-attack`**

```bash
hydra -l lab-5-linux-ep \
  -P /tmp/lab5-l3-passwords.txt \
  -t 2 -V \
  ssh://192.168.60.10

ssh \
  -o PreferredAuthentications=password \
  -o PubkeyAuthentication=no \
  lab-5-linux-ep@192.168.60.10
```

Не делать долгих пауз: правило `100307` связывает SSH-этапы за 300 секунд, а `100306` ожидает событие создания службы в течение 600 секунд после предыдущего тревожного этапа.

**Рисунок 20 — Начало повторной атаки Hydra на действующий SSH.**

![Повтор Hydra](../images/LOCAL-L3/20-hydra-replay.png)

**Рисунок 21 — Успешный парольный вход с Kali в повторном прогоне.**

![Повтор успешного SSH-входа](../images/LOCAL-L3/21-ssh-replay.png)

### 9.2 Новая служба с другим именем

**ВМ: `lab-5-linux-ep` внутри только что открытого SSH-сеанса**

```bash
sudo tee /etc/systemd/system/lab5-local-l3-retest.service >/dev/null <<'EOF'
[Unit]
Description=LOCAL-L3 Retest Persistence Service
After=network.target

[Service]
Type=oneshot
ExecStart=/usr/bin/logger -t lab5-local-l3 "LOCAL-L3 training service executed"
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now lab5-local-l3-retest.service
systemctl status lab5-local-l3-retest.service --no-pager -l
```

**Рисунок 22 — Повторное создание, включение и запуск другой systemd-службы.**

![Результат повторного создания службы](../images/LOCAL-L3/22-systemd-replay.png)

### 9.3 Живые оповещения Wazuh Manager

**ВМ: `lab-5-wazuh-server`**

```bash
sudo grep 'LOCAL-L3' /var/ossec/logs/alerts/alerts.json \
  | sed -E 's/^\{"timestamp":"([^"]+)","rule":\{"level":([0-9]+),"description":"([^"]+)","id":"([0-9]+)".*/\1 | ID=\4 | Level=\2 | \3/' \
  | tail -n 25
```

Фактический новый цикл событий от 04.11.2026 (UTC):

| Время, UTC | Alert ID | Level | Значение |
|---|---:|---:|---|
| 20:41:34–20:41:38 | `100301` | 5 | Отдельные неудачные SSH-пароли от `192.168.50.10` |
| 20:41:38 | `100302` | 10 | SSH brute force |
| 20:41:44 | `100307` | 12 | Успешный SSH-вход после перебора с того же IP |
| **20:41:56** | **`100306`** | **14** | **Создание новой systemd-службы после цепочки SSH** |
| 20:41:56 | `100305` | 7 | Выполнение учебной службы |

**Рисунок 23 — Реальные события в `alerts.json`, включая итоговое `100306`.**

![Живые оповещения Manager](../images/LOCAL-L3/23-alerts-live.png)

**ВМ: `lab-5-attack`, браузер**. В `https://192.168.60.30/` открыть **Threat Hunting → Events**, выставить временной интервал повторной атаки и фильтр `rule.groups: local_l3a`. Вывести столбцы `timestamp`, `agent.name`, `rule.description`, `rule.level`, `rule.id`.

**Рисунок 24 — Девять реальных оповещений LOCAL-L3 в Wazuh Dashboard.**

![Итоговая таблица SIEM](../images/LOCAL-L3/24-dashboard-live.png)

На Dashboard видно **9 событий** и итоговое `100306` Level 14. Отдельные ID `100303` и `100304` могут быть заменены дочерними корреляционными ID на той же записи и поэтому не обязаны показываться как две дополнительные строки. Развёрнутый `full_log` итоговой записи отдельным скриншотом не предоставлен; его содержимое не реконструируется искусственно.

## 10. Итог испытаний и критерии зачёта

| Испытание | Фактический результат |
|---|---|
| Разведка | Nmap нашёл открытый SSH 22/tcp |
| Первый SSH-перебор | События `Failed password` зафиксированы в journald |
| Успешный вход | `Accepted password` с IP `192.168.50.10` |
| Создание закрепления | Файл `.service` создан; auditd фиксирует `nametype=CREATE` |
| Нормализация | `sshd`, `auditd` и готовый `lab5-local-l3-logger` подтверждены Phase 2 |
| XML | `wazuh-analysisd -t` успешно завершился |
| Positive Logtest | `100302` → `100307` → `100306` для `other-training.service` |
| Живой повтор | `100306` Level 14 обнаружен в `alerts.json` и Dashboard |

**Ожидаемый результат: цепочка обнаружена.** На живом стенде Wazuh нашёл всю последовательность. Важно: событие `auditd` само по себе не содержит IP удалённого SSH-клиента; итоговое правило доказывает **временное совпадение на одном Endpoint после подозрительного SSH-входа**, а не криптографически установленную связь отдельного процесса с конкретным сеансом. Проверка всех возможных системных путей для юнитов в данный вариант не входит: шаблон нацелен на `/etc/systemd/system/*.service`.

В отчёте студента должны быть: подключённый агент и два источника; Nmap и Hydra; успех SSH; файл службы и её статус; журналы `journald`/`auditd`; Phase 2; собственный набор правил; один положительный Logtest; доказательство **повторной** реальной атаки; финальные оповещения Dashboard; анализ ограничений корреляции.

## 11. Завершение и восстановление стенда

До сдачи лабораторной **не удалять** собственные XML и доказательные журналы. Для следующего независимого прогона использовать снимок `lab5-pre-attacks-v1`. Если нужно убрать только учебные unit-файлы после сохранения результатов, убедиться в точном имени объекта и отключить службу перед перемещением файла в заранее согласованное безопасное место; не затрагивать чужие systemd-юниты и не очищать `/var/log/audit/audit.log` либо `journalctl`.

Текущие результаты оформлены на снимке Wazuh Dashboard и текстовых выводах; фактическое создание окончательного снимка гипервизора **в предоставленных материалах не подтверждено**.

## 12. Типовые ошибки

| Симптом | Причина или действие |
|---|---|
| `Rule exists` в `auditctl` | Правило уже добавлено; не повторять операцию |
| Phase 1 есть, Phase 2 отсутствует для `lab5-local-l3` | Установить готовый пользовательский декодер и перезапустить Manager |
| Только `100304` без `100306` | Не было предшествующего `100307` или истекло окно корреляции |
| После перебора вход с другого IP не даёт `100307` | Это **правильное** действие `same_srcip` |
| Файл уже существует; нет `CREATE` | Новая запись может быть `NORMAL`; использовать новый учебный `.service` |
| В `wazuh-logtest` есть `100306`, а в Dashboard его нет | Logtest не передаёт тесты в живую SIEM; заново выполнить реальную последовательность |
| `100303`/`100304` не видны отдельно | На том же сообщении отображается дочерний `100307`/`100306` |
| Время в Endpoint и Dashboard различается | Сопоставить UTC, EST и часовой пояс интерфейса; не сравнивать только часы |
| При копировании консоли `-bash: Nov: command not found` | Скопирован вывод журнала как команды; повторить только команды из блока `bash` |

## 13. Справочные материалы

- [Wazuh — правила XML](https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html)
- [Wazuh — декодеры XML](https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/decoders.html)
- [Wazuh — journald](https://documentation.wazuh.com/current/user-manual/capabilities/log-data-collection/journald.html)
- [Wazuh — настройка localfile](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/localfile.html)
- [Wazuh — auditd](https://documentation.wazuh.com/current/user-manual/capabilities/system-calls-monitoring/audit-configuration.html)

---

*Отчёт составлен по реальным логам, скриншотам архива `Local-L3-A.zip` и результатам Logtest/живого прогона от 04.11.2026. Включены только доказательные кадры; старые проверки корреляции «создание → запуск» исключены как не соответствующие финальному заданию.*


---

[К оглавлению](../README.md) · [Варианты](../common/variants_1_18.md) · [Стенд](../common/stand_preparation_IDS_IPS_SIEM.md) · [Правила Wazuh](../guides/wazuh_rules_guide.md)

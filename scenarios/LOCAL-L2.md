# LOCAL-L2 — выявление SSH-перебора и создания привилегированной учётной записи в Wazuh SIEM

[К оглавлению](../README.md) · [Варианты](../common/variants_1_18.md) · [Стенд](../common/stand_preparation_IDS_IPS_SIEM.md) · [Правила Wazuh](../guides/wazuh_rules_guide.md)

> **Статус доказательств.** Скриншоты и фактические результаты относятся к исходным прогонам LAB-5. Команды захвата адаптированы к определению интерфейса по IP. Повторная проверка этих редакций на VirtualBox не выполнялась; имена интерфейсов на исторических кадрах могут отличаться. Реконструированные сигнатуры, если так обозначены в исходном тексте, требуют проверки при воспроизведении.

> **Лабораторная работа по SIEM · Linux · НИУ МИЭТ**  
> **Вариант:** `LOCAL-L2`  
> **Редакция:** 1.0 · 04.11.2026  
> **Версия документа:** ПРЕПОДАВАТЕЛЬ — полный эталон: команды, проверенный XML, фактические результаты и скриншоты

## 1. Цель работы

Изучить сбор событий Linux, нормализацию журналов стандартными декодерами Wazuh и разработку пользовательских правил обнаружения и корреляции. Выполнить последовательность действий: **разведка SSH → пять неправильных паролей → успешный парольный вход → создание учётной записи с включением в `sudo`**. На основании собственных журналов разработать правила `100201–100204`, проверить их в Logtest и в работающей SIEM.

**Граница задания:** только индивидуальный учебный стенд. В этом сценарии Suricata IDS/IPS не используется; источниками SIEM выступают `journald` и `auditd`. В подготовленном преподавателем стенде штатные правила обнаружения Wazuh отключены, но стандартные декодеры сохранены; обнаружение реализуется собственными правилами. При подключении и настройке агента не заменяйте конфигурацию целиком.

**Принцип:** первый эксперимент нужен для получения реальных событий **до** создания правил, второй — для проверки готовой детекции. Дополнительные журналы и каталоги с копиями событий не создаются; системные журналы не очищаются, а просматриваются через фильтры по времени и источнику.

## 2. Состав стенда и исходные условия

| ВМ | ОС и назначение | IP-адрес |
|---|---|---|
| `lab-5-attack` | Kali Linux; разведка, Hydra, SSH-клиент | `192.168.50.10` |
| `lab-5-router` | Debian 13; маршрутизация между сегментами | `192.168.50.1` / `192.168.60.1` |
| `lab-5-linux-ep` | Debian 13; целевая система, ssh, auditd, Wazuh Agent | `192.168.60.10` |
| `lab-5-wazuh-server` | Ubuntu 24.04; Wazuh Manager, Indexer, Dashboard | `192.168.60.30` |

**Поток событий:** `Kali → Router → Linux Endpoint → Wazuh Agent → Wazuh Manager → Dashboard`.

Условия: ВМ включены, сеть работает, пакеты Wazuh Agent, `openssh-server`, `auditd`, `hydra`, `nmap` установлены, известен действующий пароль пользователя `lab-5-linux-ep`. Пользователя `lab5-l2a` перед первым экспериментом **не должно быть**. Исходное состояние стенда рекомендуется восстановить из снапшота `lab5-pre-attacks-v1` **до начала работы**; не откатывайте ВМ между этапами одной лабораторной.

> **Где выполнять команды.** Каждый блок явно подписан названием ВМ. Команды для Wazuh Manager не вводятся на Linux Endpoint, и наоборот. После подключения по SSH команды выполняются уже в гостевой Linux Endpoint. Для интерактивного Zsh на Kali при вставке строк `# ...` один раз выполните `setopt interactivecomments`.

## 3. Подключение Wazuh Agent

### 3.1 Проверка Wazuh Manager

**ВМ: `lab-5-wazuh-server`**

```bash
# Проверяем, что Manager и компоненты Dashboard работают.
sudo systemctl is-active wazuh-manager wazuh-indexer wazuh-dashboard filebeat

# Просматриваем доступных агентов.
sudo /var/ossec/bin/agent_control -l
```

Если `wazuh-manager` находится в состоянии `failed` или `inactive`, а остальные сервисы исправны:

```bash
# Перезапускаем только отказавший компонент Wazuh.
sudo systemctl restart wazuh-manager
sudo systemctl is-active wazuh-manager

# Проверяем доступность API: TCP-порт 55000.
sudo ss -lntp | grep ':55000'
```

**Проверка:** Manager — `active`, API прослушивает `55000`. Dashboard: `https://192.168.60.30/`. При статусе API `Offline` сначала нажмите `Refresh` → `Check connection`; адрес `127.0.0.1:55000` в настройках Dashboard корректен, если Dashboard и Manager находятся на одной ВМ.

### 3.2 Настройка Linux-агента

**ВМ: `lab-5-linux-ep`**

```bash
# Проверяем пакет и службу агента.
dpkg-query -W wazuh-agent
systemctl is-active wazuh-agent

# Проверяем текущий адрес менеджера в секции client.
sudo grep -A 7 '<client>' /var/ossec/etc/ossec.conf
```

При необходимости указываем адрес менеджера **только внутри `<client>`**:

```bash
# Сохраняем резервную копию исходного файла.
sudo cp -a /var/ossec/etc/ossec.conf /var/ossec/etc/ossec.conf.bak-local-l2a

# Меняем только адрес сервера в секции client, не трогая остальные параметры.
sudo sed -i '/<client>/,/<\/client>/s|<address>[^<]*</address>|<address>192.168.60.30</address>|' \
  /var/ossec/etc/ossec.conf

# Применяем настройку подключения.
sudo systemctl restart wazuh-agent
sudo systemctl is-active wazuh-agent
```

**ВМ: `lab-5-wazuh-server`**

```bash
# Проверяем регистрацию и фактическое соединение агента.
sudo /var/ossec/bin/agent_control -l
```

**Контроль:** запись `lab-5-linux-ep` имеет статус `Active`. Статус `Active` означает подключение агента, **но ещё не доказывает сбор нужных журналов**. Если агент не подключается, проверьте `/var/ossec/logs/ossec.log` на Endpoint и доступность Manager `192.168.60.30`.

**Рисунок 01 — Подключённый Linux Endpoint в списке агентов Wazuh.**

![Подключённый Linux Endpoint в списке агентов Wazuh](../images/LOCAL-L2/01-agent-active.png)

## 4. Подключение источников Linux

**ВМ: `lab-5-linux-ep`**

```bash
# Проверяем, какие локальные источники логов уже указаны агенту.
sudo grep -A 3 -E '<log_format>(journald|audit)</log_format>' \
  /var/ossec/etc/ossec.conf

# Проверяем, что auditd работает и его журнал существует.
systemctl is-active auditd
sudo ls -l /var/log/audit/audit.log
```

В `<ossec_config>` необходимы **две самостоятельные секции `<localfile>`**:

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

Если обе секции уже имеются, **не дублируйте их**. Если одного или обоих источников нет, добавьте только отсутствующие секции следующей командой.

```bash
# Добавляем недостающие источники внутрь ossec_config.
# Повторный запуск не создаёт дубликатов.
sudo python3 - <<'PY'
from pathlib import Path
p = Path('/var/ossec/etc/ossec.conf')
s = p.read_text()
blocks = []
if '<location>journald</location>' not in s:
    blocks.append('  <localfile>\n    <log_format>journald</log_format>\n    <location>journald</location>\n  </localfile>')
if '<location>/var/log/audit/audit.log</location>' not in s:
    blocks.append('  <localfile>\n    <log_format>audit</log_format>\n    <location>/var/log/audit/audit.log</location>\n  </localfile>')
if blocks:
    if '</ossec_config>' not in s:
        raise SystemExit('Не найден закрывающий тег ossec_config; конфигурация не изменена')
    s = s.replace('</ossec_config>', '\n'.join(blocks) + '\n</ossec_config>', 1)
    p.write_text(s)
    print('Добавлены отсутствующие источники')
else:
    print('Источники уже настроены, изменений нет')
PY

# Если конфигурация изменилась, перезапускаем агент.
sudo systemctl restart wazuh-agent
sudo systemctl is-active wazuh-agent
```

**Аудит учётных записей.** Используем уже подготовленный в базовом стенде ключ `lab5_identity`: контроль изменений `/etc/passwd`, `/etc/group`, `/etc/shadow`.

```bash
# Смотрим действующие правила auditd.
sudo auditctl -l | grep -E 'lab5_identity|lab5_exec'
```

Если в индивидуальном стенде **отсутствует** необходимый контроль конкретного файла, добавьте правило только для отсутствующего пути:

```bash
# Выполняйте только для тех путей, которых нет в выводе auditctl -l.
sudo auditctl -w /etc/passwd -p wa -k lab5_identity
sudo auditctl -w /etc/group  -p wa -k lab5_identity
sudo auditctl -w /etc/shadow -p wa -k lab5_identity
```

**Расшифровка:** `-w` — отслеживаемый путь; `-p wa` — запись и изменение атрибутов; `-k` — удобный ключ для `ausearch`. Если для всех трёх файлов правило уже задано, ничего не добавляйте. Правила, добавленные через `auditctl`, действуют до перезагрузки, если не сохранены в постоянной конфигурации auditd.

**Рисунок 02 — Подключение источников journald и auditd в ossec.conf.**

![Подключение источников journald и auditd в ossec.conf](../images/LOCAL-L2/02-log-sources.png)

## 5. Первый эксперимент: формирование событий атаки

Перед запуском убедитесь, что **собственные правила LOCAL-L2 ещё не созданы**. Первый эксперимент нужен для исследования журналов до разработки детекторов.

**ВМ: `lab-5-linux-ep`**

```bash
# До первого эксперимента пользователя lab5-l2a не должно быть.
getent passwd lab5-l2a || echo 'Учебная запись отсутствует'
```

### 5.1 Разведка SSH

**ВМ: `lab-5-attack`**

```bash
# -Pn — не выполнять отдельный host discovery.
# -sT — TCP Connect Scan; -sV — определение версии службы.
# -p 22 — проверить только SSH; --reason — причина состояния порта.
nmap -Pn -sT -sV -p 22 --reason 192.168.60.10
```

**Контроль:** порт `22/tcp` открыт, определена служба OpenSSH. Сканирование выполняется только для учебного Linux Endpoint.

**Рисунок 03 — Обнаружение открытой службы SSH средствами Nmap.**

![Обнаружение открытой службы SSH средствами Nmap](../images/LOCAL-L2/03-nmap-ssh.png)

### 5.2 Пять неудачных попыток Hydra

**ВМ: `lab-5-attack`**

```bash
# Создаём маленький словарь заведомо неправильных паролей.
cat > ~/local-l2a-passwords.txt <<'EOF'
Lab5Wrong001!
Lab5Wrong002!
Lab5Wrong003!
Lab5Wrong004!
Lab5Wrong005!
EOF

# Защищаем словарь и проверяем число паролей.
chmod 600 ~/local-l2a-passwords.txt
wc -l ~/local-l2a-passwords.txt

# -l — проверяемая учётная запись.
# -P — локальный словарь (пять неправильных паролей).
# -t 1 — одна параллельная задача; -V — все попытки.
hydra -l lab-5-linux-ep -P ~/local-l2a-passwords.txt \
  -s 22 -t 1 -W 2 -V ssh://192.168.60.10
```

**Контроль:** попытки завершились без найденного действующего пароля. Они должны породить пять событий `Failed password` в Linux Endpoint.

**Рисунок 04 — Пять неудачных попыток парольной аутентификации Hydra.**

![Пять неудачных попыток парольной аутентификации Hydra](../images/LOCAL-L2/04-hydra.png)

### 5.3 Успешный парольный вход

**ВМ: `lab-5-attack`**

```bash
# Принудительно используем парольную аутентификацию;
# событие должно относиться к Accepted password, а не к publickey.
ssh -o PubkeyAuthentication=no \
  -o PreferredAuthentications=password \
  lab-5-linux-ep@192.168.60.10
```

Введите **действующий пароль** пользователя `lab-5-linux-ep`. После успешного входа вы работаете уже внутри ВМ `lab-5-linux-ep`.

### 5.4 Создание привилегированной учётной записи

**ВМ: `lab-5-linux-ep`, в SSH-сеансе с Kali**

```bash
# -m — создать домашний каталог; -s — указать Bash;
# -G sudo — сразу включить новую запись в административную группу.
sudo useradd -m -s /bin/bash -G sudo lab5-l2a

# Проверяем созданную запись и фактическое членство в sudo.
id lab5-l2a
sudo -l -U lab5-l2a

# Завершаем SSH-сеанс, возвращаемся на Kali.
exit
```

**Контроль:** `id` показывает группу `sudo`; `sudo -l -U` показывает предоставленные правила sudo. **Не создавайте пользователя на ВМ `lab-5-wazuh-server`!** Там выполняются только действия с SIEM.

**Рисунок 05 — Создание учётной записи lab5-l2a с членством в sudo.**

![Создание учётной записи lab5-l2a с членством в sudo](../images/LOCAL-L2/05-useradd-sudo.png)

## 6. Исследование системных журналов

**ВМ: `lab-5-linux-ep`.** Сразу после первой атаки исследуйте события, пока они попадают в выбранный временной диапазон. `journalctl` и `ausearch` читают настоящие системные журналы; файлы с копиями событий не создаются и исходные журналы не удаляются.

### 6.1 SSH-аутентификация: journald

```bash
# -t sshd-session — сообщения SSH-аутентификации Debian 13.
# --since — ограничение по времени, без очистки журнала.
# Последний grep оставляет IP атакующей ВМ.
sudo journalctl -t sshd-session --since '30 minutes ago' \
  --no-pager -o short \
  | grep -E 'Failed password|Accepted password' \
  | grep -F '192.168.50.10'
```

**Разберите:** количество ошибок, IP отправителя, целевую учётную запись, факт успешного входа, временной интервал. Сообщения с других IP к учебной атаке не относите.

**Рисунок 06 — Записи Failed password и Accepted password в journald.**

![Записи Failed password и Accepted password в journald](../images/LOCAL-L2/06-ssh-journald.png)

### 6.2 Запуск useradd: журнал sudo

```bash
# Ищем запуск программы useradd от имени root через sudo.
sudo journalctl -t sudo --since '30 minutes ago' \
  --no-pager -o short | grep -F 'COMMAND=/usr/sbin/useradd'
```

**Разберите:** инициатор команды, целевой пользователь `root`, параметры `-G sudo`, имя новой учётной записи. Запись в журнале sudo описывает **попытку выполнения команды**, а не является отдельным доказательством успешного создания пользователя.

**Рисунок 07 — Регистрация команды useradd в журнале sudo.**

![Регистрация команды useradd в журнале sudo](../images/LOCAL-L2/07-sudo-journald.png)

### 6.3 Изменения учётных записей: auditd

```bash
# -k — ключ правила аудита; -ts today — события текущих суток;
# -i — человекочитаемые идентификаторы; grep — важные типы событий.
sudo ausearch -k lab5_identity -ts today -i \
  | grep -E 'type=PROCTITLE|type=SYSCALL' | tail -n 12
```

**Разберите:** `comm=useradd`, `exe=/usr/sbin/useradd`, `success=yes`, `auid` и `uid`. При необходимости выполните без `grep`, чтобы увидеть записи `PATH` с `/etc/passwd`, `/etc/group` и `/etc/shadow`. Важно: значение `success=yes` относится к конкретному системному вызову, а успешное создание учётной записи подтверждается также командой `id`.

**Рисунок 08 — События auditd об изменении файлов учётных записей.**

![События auditd об изменении файлов учётных записей](../images/LOCAL-L2/08-auditd-identity.png)

## 7. Исследование нормализации Wazuh Logtest

**ВМ: `lab-5-wazuh-server`.** На этой стадии не нужны собственные правила. Используются стандартные декодеры Wazuh.

```bash
# Запускаем интерактивную проверку. Каждую строку из журнала
# Linux Endpoint вставляем отдельно и нажимаем Enter.
sudo /var/ossec/bin/wazuh-logtest
```

Скопируйте из команд раздела 6 **по одному полному** сообщению `Failed password`, `Accepted password` и `sudo useradd` с исходным префиксом времени/хоста/процесса. Вставляйте их по очереди в Logtest; для завершения используйте `Ctrl+C`.

**Phase 1:** время, hostname, `program_name`. **Phase 2:** декодер `sshd` и поля для адреса/пользователя либо декодер `sudo` и сведения о выполняемой команде. **Phase 3:** проверка правил (до разработки пользовательских правил нужного оповещения может не быть).

При апробации декодер **`sshd`** извлёк `dstuser=lab-5-linux-ep`, `srcip=192.168.50.10` и `srcport=46676` для `Accepted password`. Для сообщения `sudo` стандартный декодер выделил `command=/usr/sbin/useradd -m -s /bin/bash -G sudo lab5-l2a`, `srcuser=lab-5-linux-ep`, `dstuser=root`, `tty=pts/1`. Поле `command` подходит для точной проверки аргументов учебной команды; `srcuser` — статическое поле, его нельзя проверять через `<field name="srcuser">`.

**Рисунок 09 — Нормализация успешной SSH-аутентификации в Logtest.**

![Нормализация успешной SSH-аутентификации в Logtest](../images/LOCAL-L2/09-logtest-ssh.png)

**Рисунок 10 — Нормализация команды useradd декодером sudo.**

![Нормализация команды useradd декодером sudo](../images/LOCAL-L2/10-logtest-sudo.png)

## 8. Разработка правил корреляции

**ВМ: `lab-5-wazuh-server`.** Разработайте четыре правила обнаружения в файле `/var/ossec/etc/rules/100200-local-l2a.xml`. Источники событий и структуру полей берите **из предыдущего этапа**, а синтаксис — из справочника Wazuh.

| ID | Необходимое условие обнаружения | Уровень |
|---|---|---:|
| `100201` | Неудачная парольная SSH-аутентификация | 5 |
| `100202` | Пять ошибок, относящихся к одному `srcip`, в течение 120 секунд | 10 |
| `100203` | Успешный парольный SSH-вход в течение 300 секунд после `100202`, с привязкой к тому же `srcip` | 12 |
| `100204` | Команда `useradd -m -s /bin/bash -G sudo lab5-l2a` после `100203` в течение 300 секунд | 15 |

**Важные ограничения:** после декодирования `sudo` может отсутствовать `srcip`, поэтому правило `100204` связывает события **по времени и логике предыдущих правил**, не доказывая, что это был тот же SSH-сеанс. Не применяйте `<field name="srcuser">` к статическому полю — в Wazuh 4.14.9 это вызывает ошибку загрузки. Для динамического поля `command` возможно условие `<field name="command" ...>`. Это объяснение формата полей, **не готовое правило**.

**Для изучения:** `decoded_as`, `match`, `field`, `if_sid`, `if_matched_sid`, `frequency`, `timeframe`, `same_srcip`, `noalert`, `mitre`. Для цепочки могут понадобиться вспомогательные правила без самостоятельных оповещений; число **основных** детекторов остаётся равным четырём.

```bash
# ВМ: lab-5-wazuh-server.
# Создаём полный, проверенный при апробации набор правил.
# 100205 и 100206 — служебные, без отдельных оповещений.
sudo tee /var/ossec/etc/rules/100200-local-l2a.xml > /dev/null <<'EOF'
<group name="local_l2a,">
  <!-- 100201: отдельная ошибка парольной SSH-аутентификации -->
  <rule id="100201" level="5">
    <decoded_as>sshd</decoded_as>
    <match>Failed password</match>
    <description>LOCAL-L2: Failed SSH authentication</description>
    <mitre><id>T1110.001</id></mitre>
  </rule>

  <!-- 100202: пять ошибок с одного IP за 120 секунд -->
  <rule id="100202" level="10" frequency="5" timeframe="120">
    <if_matched_sid>100201</if_matched_sid>
    <same_srcip />
    <description>LOCAL-L2: SSH brute-force from $(srcip)</description>
    <mitre><id>T1110.001</id></mitre>
  </rule>

  <!-- 100205: техническое правило успешного SSH-входа -->
  <rule id="100205" level="3" noalert="1">
    <decoded_as>sshd</decoded_as>
    <match>Accepted password for</match>
    <description>LOCAL-L2: SSH password login base rule</description>
  </rule>

  <!-- 100203: успешный SSH-вход после перебора с того же IP -->
  <rule id="100203" level="12" frequency="2" timeframe="300">
    <if_sid>100205</if_sid>
    <if_matched_sid>100202</if_matched_sid>
    <same_srcip />
    <description>LOCAL-L2: Successful SSH login after brute-force</description>
    <mitre><id>T1110.001</id><id>T1078</id></mitre>
  </rule>

  <!-- 100206: техническое правило команды создания sudo-пользователя -->
  <rule id="100206" level="3" noalert="1">
    <decoded_as>sudo</decoded_as>
    <field name="command" type="pcre2">^/usr/sbin/useradd -m -s /bin/bash -G sudo lab5-l2a$</field>
    <description>LOCAL-L2: Privileged user creation base rule</description>
  </rule>

  <!-- 100204: итоговая корреляция после подозрительного SSH-входа -->
  <rule id="100204" level="15" frequency="2" timeframe="300">
    <if_sid>100206</if_sid>
    <if_matched_sid>100203</if_matched_sid>
    <description>LOCAL-L2: Privileged account creation after SSH attack</description>
    <mitre><id>T1136.001</id><id>T1098.007</id></mitre>
  </rule>
</group>
EOF

# Проверка синтаксиса; при успехе ошибок не выводит.
sudo /var/ossec/bin/wazuh-analysisd -t
```

## 9. Проверка правил на реальных событиях первой атаки

### Положительный тест

**ВМ: `lab-5-wazuh-server`.** Для преподавательской апробации использованы **семь реальных строк, зарегистрированных в первом эксперименте**. Команда не запускает атаку повторно и не создаёт дополнительных файлов журналов.

```bash
# Пять Failed password → один Accepted password → один sudo useradd.
# Из этой последовательности Wazuh проверяет цепочку корреляции.
sudo /var/ossec/bin/wazuh-logtest <<'EOF'
Nov 04 08:53:55 lab-5-linux-ep sshd-session[4466]: Failed password for lab-5-linux-ep from 192.168.50.10 port 45130 ssh2
Nov 04 08:54:00 lab-5-linux-ep sshd-session[4466]: Failed password for lab-5-linux-ep from 192.168.50.10 port 45130 ssh2
Nov 04 08:54:05 lab-5-linux-ep sshd-session[4466]: Failed password for lab-5-linux-ep from 192.168.50.10 port 45130 ssh2
Nov 04 08:54:10 lab-5-linux-ep sshd-session[4466]: Failed password for lab-5-linux-ep from 192.168.50.10 port 45130 ssh2
Nov 04 08:54:14 lab-5-linux-ep sshd-session[4466]: Failed password for lab-5-linux-ep from 192.168.50.10 port 45130 ssh2
Nov 04 08:55:22 lab-5-linux-ep sshd-session[4475]: Accepted password for lab-5-linux-ep from 192.168.50.10 port 46676 ssh2
Nov 04 08:55:40 lab-5-linux-ep sudo[4492]: lab-5-linux-ep : TTY=pts/1 ; PWD=/home/lab-5-linux-ep ; USER=root ; COMMAND=/usr/sbin/useradd -m -s /bin/bash -G sudo lab5-l2a
EOF
```

**Зафиксированный результат:** первые четыре ошибки соответствовали `100201`, пятая — `100202` (уровень 10), успешный SSH-вход — `100203` (уровень 12), событие `sudo useradd` — `100204` (уровень 15). `100205` и `100206` — вспомогательные правила. 

**Рисунок 11 — Положительная проверка полной цепочки правил Wazuh.**

![Положительная проверка полной цепочки правил Wazuh](../images/LOCAL-L2/11-logtest-positive.png)

## 10. Повторная атака: работающая SIEM

Нужно получить **новые** события после загрузки правил в Wazuh Manager. Старые записи из первой атаки не будут автоматически повторно обработаны только из-за добавления правил.

### 10.1 Восстановление учебной учётной записи

**ВМ: `lab-5-linux-ep`**

```bash
# Убедитесь, что удаляется именно созданный в этой лабораторной
# пользователь lab5-l2a, а не рабочая учётная запись.
getent passwd lab5-l2a
sudo userdel -r lab5-l2a
getent passwd lab5-l2a || echo 'Учебная запись отсутствует'
```

Если пользователя нет, `userdel` не нужен. Удаление выполнять **только после анализа журналов первой атаки**.

### 10.2 Применение правил

**ВМ: `lab-5-wazuh-server`**

```bash
# Проверяем синтаксис до перезапуска.
sudo /var/ossec/bin/wazuh-analysisd -t

# Загружаем правила в рабочий менеджер и очищаем историю корреляции.
sudo systemctl restart wazuh-manager
sudo systemctl is-active wazuh-manager

# Проверяем активность Linux Endpoint.
sudo /var/ossec/bin/agent_control -l
```

Если проверка анализа завершилась ошибкой — **менеджер не перезапускать**, сначала исправьте XML.

### 10.3 Воспроизведение той же атаки

**ВМ: `lab-5-attack`**

```bash
# Повторяем те же пять неправильных паролей.
hydra -l lab-5-linux-ep -P ~/local-l2a-passwords.txt \
  -s 22 -t 1 -W 2 -V ssh://192.168.60.10

# Сразу после Hydra выполняем успешный парольный вход.
ssh -o PubkeyAuthentication=no \
  -o PreferredAuthentications=password \
  lab-5-linux-ep@192.168.60.10
```

**ВМ: `lab-5-linux-ep`, внутри только что открытого SSH-сеанса**

```bash
# Не откладываем: проверка исторической корреляции ограничена 300 секундами.
sudo useradd -m -s /bin/bash -G sudo lab5-l2a
id lab5-l2a
sudo -l -U lab5-l2a
exit
```

**Правило времени:** все действия от обнаружения перебора до `useradd` провести в пределах пяти минут. Длинные паузы на скриншоты в середине цепочки недопустимы.

### 10.4 Проверка оповещений менеджера

**ВМ: `lab-5-wazuh-server`**

```bash
# Оставляем только оповещения четырёх собственных правил.
sudo grep -E 'Rule: 100201|Rule: 100202|Rule: 100203|Rule: 100204' \
  /var/ossec/logs/alerts/alerts.log | tail -n 20
```

**Рисунок 13 — Срабатывания пользовательских правил в alerts.log.**

![Срабатывания пользовательских правил в alerts.log](../images/LOCAL-L2/13-alerts-log.png)

**ВМ: `lab-5-attack`, браузер Firefox.** Откройте `https://192.168.60.30/` → **Threat Hunting → Events**. Выберите временной интервал **после второго эксперимента**. Настройте отображение столбцов `timestamp`, `agent.name`, `rule.description`, `rule.level`, `rule.id`. Проверьте события по всем четырём ID и откройте итоговую запись `100204` для анализа доступных полей. Не путайте время, показанное в интерфейсе Dashboard, с локальным временем ОС внутри ВМ: могут отличаться настройки часовых поясов.

**Рисунок 14 — Семь событий LOCAL-L2 в Wazuh Dashboard.**

![Семь событий LOCAL-L2 в Wazuh Dashboard](../images/LOCAL-L2/14-dashboard.png)

**Примечание преподавателю:** на предоставленных скриншотах есть итоговая таблица из семи оповещений и консольный `alerts.log`. Развёрнутый JSON/карточка события `100204` отдельным снимком **не предоставлены**, поэтому в документе не выдаётся искусственно составленная детализация за реальный скриншот.

## 11. Результаты, отчёт и критерии зачёта

| Правило | Зафиксированный результат | Уровень | Количество оповещений |
|---|---|---:|---:|
| `100201` | Отдельные ошибки SSH | 5 | 4 |
| `100202` | Пять ошибок с одного IP | 10 | 1 |
| `100203` | Успешный парольный вход после перебора | 12 | 1 |
| `100204` | Запуск `sudo useradd -G sudo` после подозрительного входа | 15 | 1 |

**Итого семь оповещений:** пятая ошибка SSH дала корреляционное оповещение `100202`, поэтому отдельных `100201` в Dashboard четыре, а не пять. Наблюдения подтверждены также `/var/ossec/logs/alerts/alerts.log` и скриншотом Wazuh Dashboard от 04.11.2026.

**В отчёте должны присутствовать:** цель и состав стенда; подключение агента и источников; Nmap/Hydra; доказательство создания пользователя; исследование `journald` и `auditd`; два примера анализа **собственных** событий через Logtest; собственный XML и объяснение условий; положительная проверка; итоговые события Dashboard и вывод о границах корреляции.

**Зачёт:** агент подключён и собирает события; не менее четырёх правил собственной разработки корректно работают; `100202` привязан к одному источнику; `100203` учитывает предшествующий перебор; `100204` срабатывает после всей цепочки, но не на одиночное событие `sudo`; во второй атаке события действительно видны в работающем менеджере. Обязательно подтвердить членство учётной записи в `sudo` средствами Linux.

**Вывод по апробации:** установлена цепочка «неудачные SSH-входы → Brute Force → успешная парольная SSH-аутентификация → выполнение `sudo useradd -G sudo`». Положительная проверка Logtest пройдена; в реальной передаче событий агентом Wazuh сформированы оповещения правил `100201–100204`, включая финальный уровень 15. Из команды `sudo` нельзя установить IP предыдущего SSH-сеанса; правило `100204` доказывает временную последовательность, но **не причинную связь одного конкретного сеанса**. Кроме того, `sudo` фиксирует запрос на выполнение команды; фактическое создание пользователя подтверждено отдельно через `id`, `sudo -l -U` и следы auditd.

## 12. Завершение и восстановление стенда

**ВМ: `lab-5-linux-ep`**

```bash
# По окончании демонстрации удаляем только учебную запись.
if getent passwd lab5-l2a >/dev/null; then
  sudo userdel -r lab5-l2a
fi

# Проверяем отсутствие записи.
getent passwd lab5-l2a || echo 'lab5-l2a отсутствует'
```

**ВМ: `lab-5-wazuh-server`**

```bash
# Сохраняем готовые пользовательские правила для проверки и отчёта.
sudo ls -l /var/ossec/etc/rules/100200-local-l2a.xml
sudo /var/ossec/bin/wazuh-analysisd -t
```

Не удаляйте подготовленный XML до проверки преподавателем. При переходе к **другому** сценарию изолируйте правила текущего варианта, если они конфликтуют с ним. Удалять системные журналы `journald`/`auditd` и стандартные декодеры Wazuh **не требуется**.

## 13. Типичные ошибки и их устранение

| Признак | Что проверить |
|---|---|
| `API Connections: Offline` | `systemctl is-active wazuh-manager`, прослушивание `55000`, затем `Refresh` в Dashboard |
| Агент `Disconnected` | Адрес `<client><server><address>`, служба `wazuh-agent`, журнал `/var/ossec/logs/ossec.log` |
| Пустой `journalctl -t sshd-session` | Время `--since`, фактический `SYSLOG_IDENTIFIER` (`sshd-session` на Debian 13) |
| В Logtest есть Phase 2, но нет нужной Phase 3 | Декодирование есть, условия правила не выполнены; проверьте XML и историю корреляции |
| Ошибка `Field 'srcuser' is static` | Не используйте `<field name="srcuser">` для статических полей; проверьте документацию синтаксиса |
| Финальное оповещение отсутствует | Проверьте порядок событий, окна 120/300 секунд, исходные поля и наличие правил в работающем Manager |
| Команда `useradd` сообщает о существующем пользователе | Перед повторным экспериментом удалите **только учебную** учётную запись `lab5-l2a` |
| В Dashboard видны старые события | Установите узкий временной интервал второго запуска и фильтр по `rule.id` |

## 14. Справочные материалы

- [Wazuh — синтаксис правил XML](https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html)
- [Wazuh — декодеры и их поля](https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/decoders.html)
- [Wazuh — сбор journald](https://documentation.wazuh.com/current/user-manual/capabilities/log-data-collection/journald.html)
- [Wazuh — настройка localfile](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/localfile.html)
- [Wazuh — мониторинг auditd](https://documentation.wazuh.com/current/user-manual/capabilities/system-calls-monitoring/audit-configuration.html)

---

*Для повторяемости лабораторной использовались реальные команды и результаты апробации LOCAL-L2 от 04.11.2026. Составленные пользователем правила и фактические события следует проверять на собственной ВМ перед сдачей.*


---

[К оглавлению](../README.md) · [Варианты](../common/variants_1_18.md) · [Стенд](../common/stand_preparation_IDS_IPS_SIEM.md) · [Правила Wazuh](../guides/wazuh_rules_guide.md)

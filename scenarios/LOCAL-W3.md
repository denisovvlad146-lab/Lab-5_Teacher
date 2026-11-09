# LOCAL-W3 — RDP-перебор, успешный вход и установка службы Windows

[К оглавлению](../README.md) · [Варианты](../common/variants_1_18.md) · [Стенд](../common/stand_preparation_IDS_IPS_SIEM.md) · [Правила Wazuh](../guides/wazuh_rules_guide.md)

> **Статус доказательств.** Скриншоты и фактические результаты относятся к исходным прогонам LAB-5. Команды захвата адаптированы к определению интерфейса по IP. Повторная проверка этих редакций на VirtualBox не выполнялась; имена интерфейсов на исторических кадрах могут отличаться. Реконструированные сигнатуры, если так обозначены в исходном тексте, требуют проверки при воспроизведении.

**Преподавательская версия.** Апробация: 7 ноября 2026 года, автономный учебный стенд Wazuh 4.14.9. Все действия проводятся в изолированной лабораторной сети. Иллюстрации — исходные скриншоты реального эксперимента.

## 1. Цель и результат

Воспроизвести последовательность: обнаружение RDP → пять неверных паролей Administrator → успешный RDP-вход → регистрация учебной Windows-службы. Исследовать события Security `4625`/`4624` и System `7045`; создать собственные правила Wazuh и получить итоговое оповещение. Техники MITRE ATT&CK: `T1110.001`, `T1078`, `T1543.003`.

Итог апробации: в Wazuh Dashboard зафиксированы реальные оповещения `100441` (уровень 10), `100444` (11) и `100445` (13). Корреляция отражает последовательность наблюдений, но не доказывает тождество инициатора установки службы и RDP-клиента.

## 2. Состав стенда

| ВМ | ОС и назначение | IP |
|---|---|---|
| `lab-5-attack` | Kali, Nmap и FreeRDP 3 | `192.168.50.10` |
| `lab-5-router` | Маршрутизатор изолированных сегментов | `192.168.50.1`, `192.168.60.1` |
| `lab-5-windows-ep` | Windows Server 2022, RDP и Wazuh Agent | `192.168.60.20` |
| `lab-5-wazuh-server` | Ubuntu 24.04, Wazuh Manager/Indexer/Dashboard | `192.168.60.30` |

Источники этой LOCAL-работы — журналы Windows Endpoint, а не сетевой анализатор Suricata.

## 3. Подключение агента, RDP и источников

**Windows Endpoint — PowerShell администратора.** После установки Wazuh Agent открыть существующий конфигурационный файл:

```powershell
notepad "C:\Program Files (x86)\ossec-agent\ossec.conf"
```

Внутри имеющейся секции `<client>` задать сервер `192.168.60.30`, TCP/1514. В уже существующей секции `<enrollment>` (если регистрация ещё необходима) включить регистрацию на `192.168.60.30:1515`. Не создавать дубликаты секций и не заменять весь файл. Убедиться, что внутри `<ossec_config>` присутствуют источники:

```xml
<localfile>
  <location>Security</location>
  <log_format>eventchannel</log_format>
</localfile>
<localfile>
  <location>System</location>
  <log_format>eventchannel</log_format>
</localfile>
```

```powershell
Restart-Service WazuhSvc
Get-Service WazuhSvc
Test-NetConnection 192.168.60.30 -Port 1514
```

**Wazuh Server:**

```bash
sudo /var/ossec/bin/agent_control -l
```

Ожидается `WIN-0V56SCTF1I8 — Active`.

![Активный агент](../images/LOCAL-W3/01-agent-active.png)

*Рисунок 01 — Windows Agent зарегистрирован в менеджере.*

**Windows Endpoint — включение RDP в закрытом сегменте:**

```powershell
Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -Value 0
Set-Service TermService -StartupType Automatic
Start-Service TermService
Get-NetFirewallRule -Name 'RemoteDesktop-UserMode-In-TCP' | Enable-NetFirewallRule
Get-Service TermService
Get-NetTCPConnection -LocalPort 3389 -State Listen
```

NLA оставить включённым. Проверить политику блокировки Administrator до пяти неверных попыток. Для всей работы использовать только лабораторную учётную запись и изолированную сеть.

## 4. Первый эксперимент

### 4.1 Разведка — Kali

```bash
nmap -Pn -sV -p 3389 192.168.60.20
```

Ожидается `3389/tcp open ms-wbt-server`.

![Nmap](../images/LOCAL-W3/02-nmap-rdp.png)

*Рисунок 02 — подтверждение доступности RDP.*

### 4.2 Отказы аутентификации — Kali (Zsh)

```zsh
for i in 1 2 3 4 5; do
  timeout 12 xfreerdp3 /v:192.168.60.20 /u:Administrator "/p:Lab5_W3_Wrong_${i}" /cert:ignore
  sleep 2
done
```

Ожидаются пять событий Security `4625` с `LogonType=3`, `targetUserName=Administrator`, `ipAddress=192.168.50.10` (именно такие значения наблюдались в апробации).

![RDP failures](../images/LOCAL-W3/03-rdp-failures.png)

*Рисунок 03 — пять неудачных попыток RDP-аутентификации.*

### 4.3 Успешный вход — Kali (Zsh)

```zsh
read -rs "RDP_PASS?Administrator password: "
echo
printf '%s\n' '/v:192.168.60.20' '/u:Administrator' "/p:${RDP_PASS}" '/cert:ignore' '/dynamic-resolution' \
  | xfreerdp3 /args-from:stdin
unset RDP_PASS
```

В открытом RDP-сеансе работать от имени учебного Administrator. Пароль не записывать в методичку и не передавать как открытый аргумент в истории оболочки.

![Успешный RDP](../images/LOCAL-W3/04-rdp-login.png)

*Рисунок 04 — сеанс удалённого рабочего стола.*

### 4.4 Локальное действие — Windows Endpoint

**PowerShell администратора внутри RDP-сеанса:**

```powershell
Get-Service Lab5_W3_Service -ErrorAction SilentlyContinue
New-Service -Name "Lab5_W3_Service" -DisplayName "Lab5 W3 Laboratory Service" `
  -BinaryPathName "C:\Windows\System32\cmd.exe /c exit 0" `
  -StartupType Manual -Description "LOCAL-W3 laboratory service installation"
Get-Service Lab5_W3_Service
```

Служба появляется со статусом `Stopped`. Запускать её не требуется: `cmd.exe` не реализует интерфейс полноценной службы, задача эксперимента — зарегистрировать службу и зафиксировать событие `7045`.

![Создание службы](../images/LOCAL-W3/06-create-service.png)

*Рисунок 05 — регистрация учебной службы Windows.*

## 5. События Windows и их поля

**Windows Endpoint — PowerShell:**

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624,4625;StartTime=(Get-Date).AddMinutes(-30)} |
  Where-Object { $_.Message -match 'Administrator' } |
  Select-Object TimeCreated,Id,Message | Format-List

Get-WinEvent -FilterHashtable @{LogName='System';Id=7045} -MaxEvents 10 |
  Select-Object TimeCreated,Id,ProviderName,Message | Format-List
```

В первом прогоне зарегистрированы:

| ID | Источник | Подтверждённые данные |
|---|---|---|
| `4625` | Security | Administrator, Logon Type `3`, IP `192.168.50.10`, `0xc000006a` |
| `4624` | Security | Administrator, Logon Type `10`, IP `192.168.50.10` |
| `7045` | System, Service Control Manager | **Service Name** `Lab5 W3 Laboratory Service`, ImagePath `C:\Windows\System32\cmd.exe /c exit 0` |

Обратите внимание: в Event `7045` поле `ServiceName` содержит **отображаемое имя**, а не внутренний ключ `Lab5_W3_Service`. Не связывать универсальный детектор с учебным названием.

![Журнал 4624](../images/LOCAL-W3/05-event-4624.png)

*Рисунок 06 — успешный RDP-вход в Windows Security.*

## 6. Декодирование и базовая классификация

На стенде штатные декодеры Wazuh сохранены, а штатные детектирующие правила отключены. При ручной передаче JSON `wazuh-logtest` показывает `name: json`; реальные EventChannel-события агента используют `windows_eventchannel`. Поэтому инфраструктурные правила должны поддерживать **оба** пути, при этом не формировать оповещения сами по себе.

**Wazuh Server — проверить загрузку декодеров и каталогов правил:**

```bash
sudo sed -n '/<ruleset>/,/<\/ruleset>/p' /var/ossec/etc/ossec.conf | grep -E 'decoder_dir|rule_dir|rule_exclude'
```

**Wazuh Server — готовая инфраструктура (обоим комплектам методики):**

```bash
sudo tee /var/ossec/etc/rules/local-security-eventchannel-base.xml >/dev/null <<'EOF'
<group name="local_windows_base,windows,">
  <rule id="100420" level="0">
    <category>ossec</category>
    <decoded_as>windows_eventchannel</decoded_as>
    <field name="win.system.providerName" type="pcre2">.+</field>
    <description>Windows EventChannel base</description>
  </rule>
  <rule id="100424" level="0">
    <decoded_as>json</decoded_as>
    <field name="win.system.providerName" type="pcre2">.+</field>
    <description>Windows EventChannel JSON test base</description>
  </rule>
  <rule id="100421" level="0">
    <if_sid>100420,100424</if_sid>
    <field name="win.system.channel">^Security$</field>
    <description>Windows Security channel</description>
  </rule>
  <rule id="100422" level="0">
    <if_sid>100420,100424</if_sid>
    <field name="win.system.channel">^Microsoft-Windows-TaskScheduler/Operational$</field>
    <description>Windows Task Scheduler channel</description>
  </rule>
  <rule id="100423" level="0">
    <if_sid>100420,100424</if_sid>
    <field name="win.system.channel">^System$</field>
    <description>Windows System channel</description>
  </rule>
</group>
EOF
sudo /var/ossec/bin/wazuh-analysisd -t
sudo systemctl restart wazuh-manager
```

Перед установкой проверить отсутствие дублирующих ID; существующую пользовательскую инфраструктуру сохранять или согласованно обновлять. Стандартные декодеры не удалять. Проверить `agent_control -l` после перезапуска.

**Wazuh Server — наблюдение Phase 2:**

```bash
sudo /var/ossec/bin/wazuh-logtest
```

Вставить три однострочных JSON-события из XML, полученных через `Get-WinEvent ... | ForEach-Object { $_.ToXml() }`, преобразовав поля в формат `win.system`/`win.eventdata`. Отдельный ручной JSON-тест не эквивалентен фактическому поступлению событий от агента.

| Event ID | Нормализованные поля, подтверждённые Logtest |
|---|---|
| `4625` | `win.system.eventID`, `win.eventdata.targetUserName`, `win.eventdata.logonType`, `win.eventdata.ipAddress` |
| `4624` | те же поля с `logonType=10` |
| `7045` | `win.system.channel=System`, `win.eventdata.serviceName`, `win.eventdata.imagePath` |

![Нормализация](../images/LOCAL-W3/08-logtest-decoder.png)

*Рисунок 07 — декодирование JSON-события Windows.*

## 7. Правила обнаружения и корреляции

**Wazuh Server — детектирующие правила:**

```bash
sudo tee /var/ossec/etc/rules/local-w3-rules.xml >/dev/null <<'EOF'
<group name="local_w3,windows,">
  <rule id="100440" level="5">
    <if_sid>100421</if_sid>
    <field name="win.system.eventID">^4625$</field>
    <field name="win.eventdata.targetUserName">^Administrator$</field>
    <field name="win.eventdata.logonType">^3$</field>
    <description>LOCAL-W3: RDP authentication failed</description>
    <mitre><id>T1110.001</id></mitre>
  </rule>
  <rule id="100441" level="10" frequency="5" timeframe="120">
    <if_matched_sid>100440</if_matched_sid>
    <same_field>win.eventdata.ipAddress</same_field>
    <description>LOCAL-W3: RDP brute force detected</description>
    <mitre><id>T1110.001</id></mitre>
  </rule>
  <rule id="100442" level="6">
    <if_sid>100421</if_sid>
    <field name="win.system.eventID">^4624$</field>
    <field name="win.eventdata.targetUserName">^Administrator$</field>
    <field name="win.eventdata.logonType">^10$</field>
    <description>LOCAL-W3: Administrator RDP login successful</description>
    <mitre><id>T1078</id></mitre>
  </rule>
  <rule id="100443" level="7">
    <if_sid>100423</if_sid>
    <field name="win.system.eventID">^7045$</field>
    <description>LOCAL-W3: Windows service installed</description>
    <mitre><id>T1543.003</id></mitre>
  </rule>
</group>
EOF
```

**Wazuh Server — две ступени корреляции:**

```bash
sudo tee /var/ossec/etc/rules/zz-local-w3-correlation.xml >/dev/null <<'EOF'
<group name="local_w3_correlation,">
  <rule id="100444" level="11">
    <if_sid>100442</if_sid>
    <if_matched_sid>100441</if_matched_sid>
    <description>LOCAL-W3: Successful RDP login after brute force</description>
    <mitre><id>T1110.001</id><id>T1078</id></mitre>
    <group>local_w3,authentication_success,</group>
  </rule>
  <rule id="100445" level="13">
    <if_sid>100443</if_sid>
    <if_matched_sid>100444</if_matched_sid>
    <description>LOCAL-W3: RDP brute force followed by login and service installation</description>
    <mitre><id>T1543.003</id></mitre>
    <group>local_w3,attack_chain,</group>
  </rule>
</group>
EOF
sudo /var/ossec/bin/wazuh-analysisd -t
sudo systemctl restart wazuh-manager
```

| ID | Level | Назначение | MITRE |
|---|---:|---|---|
| `100440` | 5 | Отказ RDP | T1110.001 |
| `100441` | 10 | Пять отказов с одного IP | T1110.001 |
| `100442` | 6 | Успешный RDP-вход | T1078 |
| `100443` | 7 | Установка произвольной службы | T1543.003 |
| `100444` | 11 | Успешный вход после **срабатывания `100441`** | T1110.001, T1078 |
| `100445` | 13 | Установка службы после **срабатывания `100444`** | T1543.003 |

## 8. Один положительный Logtest полной цепочки

**Wazuh Server:**

```bash
{
  for i in 1 2 3 4 5; do
    printf '%s\n' '{"win":{"system":{"providerName":"Microsoft-Windows-Security-Auditing","eventID":"4625","channel":"Security","computer":"WIN-0V56SCTF1I8"},"eventdata":{"targetUserName":"Administrator","logonType":"3","ipAddress":"192.168.50.10"}}}'
  done
  printf '%s\n' '{"win":{"system":{"providerName":"Microsoft-Windows-Security-Auditing","eventID":"4624","channel":"Security","computer":"WIN-0V56SCTF1I8"},"eventdata":{"targetUserName":"Administrator","logonType":"10","ipAddress":"192.168.50.10"}}}'
  printf '%s\n' '{"win":{"system":{"providerName":"Service Control Manager","eventID":"7045","channel":"System","computer":"WIN-0V56SCTF1I8"},"eventdata":{"serviceName":"Lab5 W3 Laboratory Service","imagePath":"C:\\Windows\\System32\\cmd.exe /c exit 0","serviceType":"user mode service","startType":"demand start","accountName":"LocalSystem"}}}'
} | sudo /var/ossec/bin/wazuh-logtest 2>&1 | grep -E "id:|description:|level:|frequency:"
```

Подтверждена последовательность `100440 × 4 → 100441 → 100444 → 100445`. Последние два правила сработали без явного `frequency` (Logtest отображал внутреннее `frequency: 2`).

![Положительный тест](../images/LOCAL-W3/07-logtest-events.png)

*Рисунок 08 — проверка нормализованных событий и цепочки в Logtest.*

## 9. Повторная реальная атака и Dashboard

**Windows Endpoint — подготовка только учебного артефакта:**

```powershell
sc.exe delete Lab5_W3_Service
Get-Service Lab5_W3_Service -ErrorAction SilentlyContinue
```

При отсутствии службы вновь выполнить разделы 4.2–4.4 **после загрузки правил**, не перезапуская менеджер между стадиями. Убедиться, что Windows Agent имеет статус `Active`.

![Повтор RDP](../images/LOCAL-W3/09-repeat-rdp.png)

*Рисунок 09 — повторная RDP-аутентификация.*

![Повторная установка](../images/LOCAL-W3/10-repeat-service.png)

*Рисунок 10 — повторная регистрация службы.*

**Wazuh Server — реальные оповещения:**

```bash
sudo jq -r '
  select(.rule.id == "100441" or .rule.id == "100444" or .rule.id == "100445")
  | [.timestamp,.agent.name,.rule.id,.rule.level,.rule.description] | @tsv
' /var/ossec/logs/alerts/alerts.json | tail -n 20
```

При апробации также подтверждено отдельное реальное оповещение `100443` после установки службы, что проверяет EventChannel-путь независимо от синтетического Logtest.

![alerts.json](../images/LOCAL-W3/11-alerts-json.png)

*Рисунок 11 — оповещения из реального потока Windows.*

Открыть `https://192.168.60.30` → **Threat Hunting → Events**, задать время эксперимента и фильтр по своим детекторам. Список показывает последовательность `100441` (10) → `100444` (11) → `100445` (13) на агенте `WIN-0V56SCTF1I8`.

![Dashboard](../images/LOCAL-W3/12-dashboard-chain.png)

*Рисунок 12 — итоговая корреляционная цепочка в Wazuh Dashboard.*

## 10. Проверка и ограничения

| Критерий | Результат |
|---|---|
| Security 4625, 4624; System 7045 | Подтверждены Windows Event Log |
| Декодирование трёх форм JSON | Подтверждено Phase 2 Logtest |
| Базовая классификация System | Phase 3: `100423` |
| Детектирование установки службы | Phase 3: `100443` и реальное событие в `alerts.json` |
| Составное обнаружение | Logtest: `100441`, `100444`, `100445` |
| Настоящая атака | Dashboard: `100441` → `100444` → `100445` |

**Предел достоверности.** В завершающем событии `7045` нет IP RDP-клиента. У корреляций `100444`/`100445` без явного `frequency` не подтверждено соблюдение временного ограничения; эти правила не обеспечивают строгую сквозную привязку IP и пользователя. Поэтому результат корректно описывать как **обнаруженную последовательность связанных по истории правил на стенде**, а не доказательство единого исполнителя.

**Часовые пояса:** Windows отображала локальные `14:xx`, Wazuh сохранял `22:xx +0000`, Dashboard — `01:xx` следующего дня; сопоставлять абсолютные отметки.

## 11. Справочные материалы

- [Wazuh — XML Rules Syntax](https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html)
- [Wazuh — Windows EventChannel collection](https://documentation.wazuh.com/current/user-manual/capabilities/log-data-collection/configuration.html)
- [Wazuh — Logtest](https://documentation.wazuh.com/current/user-manual/ruleset/testing.html)
- [Microsoft — New-Service](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/new-service)


---

[К оглавлению](../README.md) · [Варианты](../common/variants_1_18.md) · [Стенд](../common/stand_preparation_IDS_IPS_SIEM.md) · [Правила Wazuh](../guides/wazuh_rules_guide.md)

# WEB-W3. XML External Entity (XXE) в OWASP AspGoat — заполненное руководство преподавателя

[К оглавлению](../README.md) · [Варианты](../common/variants_1_18.md) · [Стенд](../common/stand_preparation_IDS_IPS_SIEM.md) · [Правила Suricata](../guides/suricata_rules_guide.md)

> **Статус доказательств.** Скриншоты и фактические результаты относятся к исходным прогонам LAB-5. Команды захвата адаптированы к определению интерфейса по IP. Повторная проверка этих редакций на VirtualBox не выполнялась; имена интерфейсов на исторических кадрах могут отличаться. Реконструированные сигнатуры, если так обозначены в исходном тексте, требуют проверки при воспроизведении.

> **Перед выполнением.** Пройдите проверку стенда. `IF_KALI` обозначает интерфейс Router с адресом `192.168.50.1/24`, `IF_TARGET` — с `192.168.60.1/24`; это обозначения ролей, а не буквальные имена интерфейсов. Команды `tcpdump` ниже определяют интерфейс по адресу автоматически. Пустой результат определения означает ошибку адресации — её нужно устранить до захвата. Стендовая команда `lab5-suricata-mode` должна быть установлена и настроена в выданном образе Router.

**На Router перед первым опытом:**

```bash
ip -br -4 addr
command -v lab5-suricata-mode
sudo lab5-suricata-mode status
```

После захвата завершите `tcpdump` сочетанием `Ctrl+C`. **На Kali**, из отдельного терминала, скопируйте файлы с Router:

```zsh
mkdir -p ~/pcap_storage
read -r 'ROUTER_USER?Имя пользователя на Router: '
scp "${ROUTER_USER}@192.168.50.1:/tmp/web-*.pcap" ~/pcap_storage/
```

Команда ввода рассчитана на стандартную Zsh Kali. На Router файлы захвата должны быть доступны этому пользователю для чтения. В Wireshark открывайте файлы из `~/pcap_storage`; сохраняйте разные имена для режимов и точек захвата. Для повторного запроса ради PCAP используйте тот же `curl` с теми же параметрами; если тело ответа уже исследовано, направляйте его в `/dev/null` (`-sS -o /dev/null`).

> **Тип:** эталонный отчёт об эксперименте / материал для методического пособия.  
> **Статус:** OFF → IDS → IPS → контроль штатного запроса **подтверждены на стенде LAB-5**.  
> **Область:** только **Suricata IDS/IPS**; Wazuh/SIEM в этот эксперимент **не включается**.

## 1. Цель работы

Исследовать уязвимость **XML External Entity (XXE)** в учебном ASP.NET-приложении OWASP AspGoat на Windows Server; подтвердить чтение содержимого заранее подготовленного локального файла из XML-парсера; разработать сигнатуры Suricata, провести сравнение OFF / IDS / IPS и проверить, что обычный XML продолжает обрабатываться при активной IPS.

**Суть уязвимости.** Приложение принимает поле формы `xmlInput`, передаёт его содержимое XML-парсеру с разрешением внешних сущностей и выводит полученный результат. В учебной нагрузке определена сущность `proof`, ссылающаяся на файл `file:///C:/ProgramData/lab5-xxe-proof.txt`; при её раскрытии в ответе отображается содержимое файла. Это чтение *специально созданного учебного маркера*, не попытка получить реальные секретные файлы.

## 2. Состав стенда и критерии

| Узел | ВМ и ОС | Адрес / назначение |
|---|---|---|
| Атакующий | `lab-5-attack`, Kali Linux, Zsh | `192.168.50.10`, `curl`, Wireshark |
| IDS/IPS | `lab-5-router`, Debian 13 | `IF_KALI` — сторона Kali, `IF_TARGET` — сторона Windows |
| Цель | `lab-5-windows-ep`, Windows Server, IIS 10.0 | `192.168.60.20:8081`, OWASP AspGoat |

Целевая страница: `http://192.168.60.20:8081/Home/XXE`.

- Переключение режимов: `sudo lab5-suricata-mode off|ids|ips|status`.
- Загружаемый файл правил: `/etc/suricata/rules/lab5-student.rules`.
- Конфигурация: `/etc/suricata/suricata.yaml`, версия в эксперименте — Suricata **7.0.10**.
- `sid:1002301`, сообщение: `WEB-W3 XXE detected`.

**Критерии:** при OFF и IDS в HTTP-ответе появляется маркер локального файла, при IDS журнал показывает `allowed`; при IPS тот же POST блокируется с `blocked`, на выходе маршрутизатора отсутствует атакующий POST; при IPS штатный XML получает HTTP 200.

## 3. Подготовка Windows, Kali и XML

### 3.1 Учебный локальный файл

**Терминал — ВМ `lab-5-windows-ep` (PowerShell):**

```powershell
Set-Content -Path 'C:\ProgramData\lab5-xxe-proof.txt' `
  -Value 'LAB5_XXE_WIN_PROOF_2026' -Encoding ASCII
Get-Content 'C:\ProgramData\lab5-xxe-proof.txt'
```

**Фактически подтверждено:** файл создан, его содержимое — `LAB5_XXE_WIN_PROOF_2026`. При ограничениях записи в `C:\ProgramData` PowerShell запускается с соответствующими разрешениями. Это подготовка стенда, а не основной доказательный скриншот.

### 3.2 Авторизация AspGoat

GET на `/Home/XXE` без авторизации может возвращать 302 на `/Account/Login`. В ходе работы использована действующая cookie сессии браузера Firefox. Короткая, воспроизводимая схема:

**GUI — ВМ `lab-5-attack`, Firefox:** войти в AspGoat → открыть `/Home/XXE` → **F12 → Network / Сеть → очистить журнал → Ctrl+R** → выбрать **`XXE` типа `document`/`html`**, не `app.css` → **Headers → Request Headers → Cookie** → скопировать только всё значение заголовка (без слова `Cookie:`). Полный `Copy as cURL` не требуется.

**Терминал — ВМ `lab-5-attack` (Zsh):**

```bash
read -rs 'ASPGOAT_COOKIE?Cookie: '
echo
curl -sS --max-time 10 -b "$ASPGOAT_COOKIE" \
  -o /tmp/web-w3-page.html \
  -w 'HTTP=%{http_code} Redirect=%{redirect_url}\n' \
  'http://192.168.60.20:8081/Home/XXE'
```

**Фактически подтверждено:** `HTTP=200 Redirect=`. Сессионные cookie не публиковать и не добавлять в репозиторий; на скриншотах значения скрывать.

### 3.3 Штатный XML и XXE-нагрузка

**Терминал — ВМ `lab-5-attack` (Kali):**

```bash
cat > /tmp/web-w3-normal.xml <<'EOF'
<?xml version="1.0"?>
<root>WEB_W3_NORMAL</root>
EOF

cat > /tmp/web-w3-xxe.xml <<'EOF'
<?xml version="1.0"?>
<!DOCTYPE root [
  <!ENTITY proof SYSTEM "file:///C:/ProgramData/lab5-xxe-proof.txt">
]>
<root>&proof;</root>
EOF
```

`DOCTYPE` объявляет DTD, `ENTITY proof` — внешнюю сущность, `SYSTEM` — локальный путь на Windows Server, а `&proof;` — место подстановки содержимого файла.

## 4. OFF — уязвимость при отключённой защите

### 4.1 Отправка штатного и атакующего XML

**Терминал — ВМ `lab-5-router`:**

```bash
sudo lab5-suricata-mode off
sudo lab5-suricata-mode status
```

**Терминал — ВМ `lab-5-attack`:**

```bash
curl -sS --max-time 10 -b "$ASPGOAT_COOKIE" \
  --data-urlencode 'xmlInput@/tmp/web-w3-normal.xml' \
  -o /tmp/web-w3-normal.html \
  -w 'NORMAL HTTP=%{http_code}\n' \
  'http://192.168.60.20:8081/Home/XXE'

curl -sS --max-time 10 -b "$ASPGOAT_COOKIE" \
  --data-urlencode 'xmlInput@/tmp/web-w3-xxe.xml' \
  -o /tmp/web-w3-attack.html \
  -w 'XXE HTTP=%{http_code}\n' \
  'http://192.168.60.20:8081/Home/XXE'

grep -Eo 'WEB_W3_NORMAL|LAB5_XXE_WIN_PROOF_2026' \
  /tmp/web-w3-normal.html /tmp/web-w3-attack.html
```

**Подтверждённый результат:** обычный XML вернул `WEB_W3_NORMAL`; документ с сущностью вернул `LAB5_XXE_WIN_PROOF_2026`; оба ответа — HTTP 200. Это доказывает раскрытие внешней сущности и чтение локального учебного файла. Код 200 без маркера сам по себе не был бы достаточным доказательством.

![Рисунок 1. Различие результатов обработки штатного XML и XXE](../images/WEB-W3/01-off-compare.png)

*Рисунок 1 — Уязвимый XML-парсер раскрывает сущность и помещает содержимое локального файла Windows в HTTP-ответ.*

### 4.2 Захват и анализ HTTP-трафика

**Терминал — ВМ `lab-5-router`:**

```bash
sudo tcpdump -i "$(ip -o -4 addr show | awk '$4 == "192.168.50.1/24" {print $2; exit}')" -nn -s 0 \
  -w /tmp/web-w3-off.pcap \
  'host 192.168.50.10 and host 192.168.60.20 and tcp port 8081'
```

Запускать `tcpdump` **до повторного POST**. После запроса `curl --data-urlencode 'xmlInput@/tmp/web-w3-xxe.xml' ...` остановить `tcpdump` через **Ctrl+C**. Записать PCAP, не включая в публикацию исходные cookie.

**Терминал — ВМ `lab-5-router`:**

```bash
sudo chmod 644 /tmp/web-w3-off.pcap
```

**Терминал — ВМ `lab-5-attack`:**

```bash
mkdir -p ~/pcap_storage
scp lab-5-router@192.168.50.1:/tmp/web-w3-off.pcap ~/pcap_storage/
wireshark ~/pcap_storage/web-w3-off.pcap
```

**GUI — Wireshark (Kali):** фильтр `http.request && http.request.method == "POST"`; выбрать `POST /Home/XXE` и раскрыть **HTML Form URL Encoded → Form item → Key: xmlInput / Value**.

![Рисунок 2. XXE в параметре xmlInput HTTP POST](../images/WEB-W3/02-off-http-form.png)

*Рисунок 2 — Wireshark декодирует значение поля `xmlInput`, показывая `DOCTYPE`, `ENTITY`, `file:///...`. В действительном HTTP-теле форма передавалась URL-кодированной.*

**Существенная деталь для сигнатуры:** `--data-urlencode 'xmlInput@FILE'` передаёт **`application/x-www-form-urlencoded`**, поэтому в необработанном `http.request_body` находится `xmlInput=%3C...`, включая `%3C%21DOCTYPE`, `%3C%21ENTITY` и `file%3A%2F%2F%2F`. Wireshark показывает **декодированное представление**, не буквальную последовательность переданных байтов.

## 5. IDS — обнаружение без блокирования

### 5.1 Проверенная сигнатура

**Терминал — ВМ `lab-5-router`:**

```suricata
alert http 192.168.50.10 any -> 192.168.60.20 8081 (msg:"WEB-W3 XXE detected"; flow:established,to_server; http.method; content:"POST"; http.uri; content:"/Home/XXE"; startswith; http.request_body; content:"xmlInput="; startswith; content:"%3C%21DOCTYPE"; nocase; content:"%3C%21ENTITY"; nocase; content:"file%3A%2F%2F%2F"; nocase; sid:1002301; rev:1;)
```

Полная IDS-сигнатура приведена в этом Markdown ниже; отдельный файл из архива для её копирования не требуется. `http.method` проверяет POST, `http.uri` — путь `/Home/XXE`, `http.request_body` — закодированные символы DTD, внешней сущности и `file:///`. Это **учебное правило, настроенное на конкретный способ передачи XML**, а не универсальный детектор XXE.

**Терминал — ВМ `lab-5-router`:**

```bash
sudo tee /etc/suricata/rules/web-w3.rules > /dev/null <<'EOF'
alert http 192.168.50.10 any -> 192.168.60.20 8081 (msg:"WEB-W3 XXE detected"; flow:established,to_server; http.method; content:"POST"; http.uri; content:"/Home/XXE"; startswith; http.request_body; content:"xmlInput="; startswith; content:"%3C%21DOCTYPE"; nocase; content:"%3C%21ENTITY"; nocase; content:"file%3A%2F%2F%2F"; nocase; sid:1002301; rev:1;)
EOF

sudo cp /etc/suricata/rules/web-w3.rules \
  /etc/suricata/rules/lab5-student.rules

sudo suricata -T \
  -c /etc/suricata/suricata.yaml \
  -S /etc/suricata/rules/lab5-student.rules

sudo lab5-suricata-mode ids
sudo lab5-suricata-mode status
```

**Важно:** сигнатура записана одной строкой. При копировании многострочного правила без корректного экранирования Suricata может выдавать `Signature missing required value "sid"`.

### 5.2 Результат IDS и журнал

**Терминал — ВМ `lab-5-attack`:**

```bash
curl -sS --max-time 10 -b "$ASPGOAT_COOKIE" \
  --data-urlencode 'xmlInput@/tmp/web-w3-xxe.xml' \
  -o /tmp/web-w3-ids.html \
  -w 'IDS HTTP=%{http_code}\n' \
  'http://192.168.60.20:8081/Home/XXE'

grep -o 'LAB5_XXE_WIN_PROOF_2026' /tmp/web-w3-ids.html
```

**Фактически:** `IDS HTTP=200`, маркер `LAB5_XXE_WIN_PROOF_2026` прочитан снова — IDS пропустила запрос.

![Рисунок 3. Чтение тестового файла при включённой IDS](../images/WEB-W3/03-ids-read-proof.png)

*Рисунок 3 — При IDS уязвимость по-прежнему эксплуатируется: HTTP 200 и содержимое тестового файла.*

**Терминал — ВМ `lab-5-router`:**

```bash
sudo jq -r '
  select(.event_type == "alert")
  | select(.alert.signature_id == 1002301)
  | [.timestamp, .alert.signature, .alert.action]
  | @tsv
' /var/log/suricata/eve.json | tail -n 5
```

**Фактически:** `WEB-W3 XXE detected    allowed`.

![Рисунок 4. Срабатывание WEB-W3 в режиме IDS](../images/WEB-W3/04-ids-alert-allowed.png)

*Рисунок 4 — Событие с SID 1002301 и действием `allowed` в журнале Suricata EVE JSON.*

## 6. IPS — предотвращение XXE

### 6.1 Переключение на `drop`

**Терминал — ВМ `lab-5-router`:**

```bash
sudo lab5-suricata-mode off
sudo cp /etc/suricata/rules/web-w3.rules /etc/suricata/rules/web-w3-ids.rules
sudo sed 's/^alert http /drop http /' \
  /etc/suricata/rules/web-w3-ids.rules \
  | sudo tee /etc/suricata/rules/web-w3-ips.rules > /dev/null
sudo cp /etc/suricata/rules/web-w3-ips.rules \
  /etc/suricata/rules/lab5-student.rules
sudo suricata -T -c /etc/suricata/suricata.yaml \
  -S /etc/suricata/rules/lab5-student.rules
sudo lab5-suricata-mode ips
sudo lab5-suricata-mode status
```

Фактически установлен `IPS`. Вариант `drop` создаётся приведённой выше командой из IDS-сигнатуры. Запись обнаружения и блокирования имеет **один и тот же SID** (`1002301`), так как различие — в действии правила.

### 6.2 Запись трафика на входе и выходе

**Терминал № 1 — ВМ `lab-5-router`, `IF_KALI` (вход):**

```bash
sudo tcpdump -i "$(ip -o -4 addr show | awk '$4 == "192.168.50.1/24" {print $2; exit}')" -nn -s 0 \
  -w /tmp/web-w3-ips-in.pcap \
  'host 192.168.50.10 and host 192.168.60.20 and tcp port 8081'
```

**Терминал № 2 — ВМ `lab-5-router`, `IF_TARGET` (выход):**

```bash
sudo tcpdump -i "$(ip -o -4 addr show | awk '$4 == "192.168.60.1/24" {print $2; exit}')" -nn -s 0 \
  -w /tmp/web-w3-ips-out.pcap \
  'host 192.168.50.10 and host 192.168.60.20 and tcp port 8081'
```

Записи запускались одновременно, до отправки тестового POST. Остановить обе через `Ctrl+C` после завершения `curl`.

### 6.3 Повторение XXE

**Терминал — ВМ `lab-5-attack`:**

```bash
curl -sS --max-time 10 -b "$ASPGOAT_COOKIE" \
  --data-urlencode 'xmlInput@/tmp/web-w3-xxe.xml' \
  -o /tmp/web-w3-ips.html \
  -w 'IPS HTTP=%{http_code}\n' \
  'http://192.168.60.20:8081/Home/XXE'
```

**Фактически:** `curl: (28) Operation timed out ...`, `IPS HTTP=000`. Данные Windows-файла клиентом не получены.

![Рисунок 5. Тайм-аут curl при срабатывании IPS](../images/WEB-W3/05-ips-timeout.png)

*Рисунок 5 — Атакующий HTTP POST не получил ответа после включения блокирования.*

**Терминал — ВМ `lab-5-router`:**

```bash
sudo jq -r '
  select(.event_type == "alert")
  | select(.alert.signature_id == 1002301)
  | [.timestamp, .alert.signature, .alert.action]
  | @tsv
' /var/log/suricata/eve.json | tail -n 5
```

**Фактически:** запись с `allowed` (IDS) и запись с `blocked` (IPS).

![Рисунок 6. События allowed и blocked в EVE JSON](../images/WEB-W3/06-ips-alert-blocked.png)

*Рисунок 6 — Совместное доказательство различия режимов IDS и IPS по одной сигнатуре.*

### 6.4 Сравнение сетевого трафика

**Терминал — ВМ `lab-5-router`:**

```bash
sudo chmod 644 /tmp/web-w3-ips-{in,out}.pcap
```

**Терминал — ВМ `lab-5-attack`:**

```bash
scp lab-5-router@192.168.50.1:/tmp/web-w3-ips-in.pcap ~/pcap_storage/
scp lab-5-router@192.168.50.1:/tmp/web-w3-ips-out.pcap ~/pcap_storage/
```

**GUI — Wireshark, ВМ `lab-5-attack`:** открыть два PCAP через **File → Open**. Для входящего фильтр `http.request.method == "POST"`, для выходящего — `tcp.port == 8081`.

![Рисунок 7. POST на входном интерфейсе IPS](../images/WEB-W3/07-ips-in.png)

*Рисунок 7 — XXE-запрос наблюдается на входе `IF_KALI`. Значение cookie на снимке скрыто.*

![Рисунок 8. Только TCP-рукопожатие на выходе IPS](../images/WEB-W3/08-ips-out.png)

*Рисунок 8 — На `IF_TARGET` зафиксированы SYN → SYN/ACK → ACK, но HTTP POST с XXE отсутствует. Это подтверждает блокирование полезной нагрузки на маршрутизаторе.*

## 7. IPS — контроль штатного XML

Включённая IPS не должна запрещать все POST-запросы к AspGoat.

**Терминал — ВМ `lab-5-router`:**

```bash
sudo lab5-suricata-mode status
sudo tcpdump -i "$(ip -o -4 addr show | awk '$4 == "192.168.60.1/24" {print $2; exit}')" -nn -s 0 \
  -w /tmp/web-w3-control-out.pcap \
  'host 192.168.50.10 and host 192.168.60.20 and tcp port 8081'
```

**Терминал — ВМ `lab-5-attack`:**

```bash
curl -sS --max-time 10 -b "$ASPGOAT_COOKIE" \
  --data-urlencode 'xmlInput@/tmp/web-w3-normal.xml' \
  -o /tmp/web-w3-control.html \
  -w 'HTTP=%{http_code}\n' \
  'http://192.168.60.20:8081/Home/XXE'

grep -o 'WEB_W3_NORMAL' /tmp/web-w3-control.html
```

**Фактически:** `HTTP=200`, `WEB_W3_NORMAL` присутствует в ответе.

![Рисунок 9. Обычный XML проходит через IPS](../images/WEB-W3/09-control-http200.png)

*Рисунок 9 — Ответ на штатный POST с `xmlInput` успешно получен при действующей IPS.*

После завершения теста остановить `tcpdump` через `Ctrl+C` и перенести файл захвата:

**Терминал — ВМ `lab-5-router`:**

```bash
sudo chmod 644 /tmp/web-w3-control-out.pcap
```

**Терминал — ВМ `lab-5-attack`:**

```bash
scp lab-5-router@192.168.50.1:/tmp/web-w3-control-out.pcap ~/pcap_storage/
wireshark ~/pcap_storage/web-w3-control-out.pcap
```

**GUI — Wireshark:** фильтр `http`. В захвате есть POST `/Home/XXE` с обычным XML и ответ `HTTP/1.1 200 OK`.

![Рисунок 10. Штатный XML и HTTP 200 на выходе IPS](../images/WEB-W3/10-control-http.png)

*Рисунок 10 — На выходном интерфейсе при режиме IPS штатный XML дошёл до Windows, а сервер отправил HTTP 200.*

## 8. Результаты и выводы

| Этап | Признаки атаки / трафик | Результат |
|---|---|---|
| **OFF — обычный XML** | Форма `xmlInput` без DTD | `HTTP=200`, `WEB_W3_NORMAL` |
| **OFF — XXE** | Внешняя `ENTITY` с `file:///C:/ProgramData/lab5-xxe-proof.txt` | `HTTP=200`, прочитан `LAB5_XXE_WIN_PROOF_2026` |
| **IDS — XXE** | Сигнатура `alert`, SID `1002301` | Файл прочитан; в EVE JSON `allowed` |
| **IPS — XXE** | Сигнатура `drop`, SID `1002301` | `HTTP=000`, `blocked`; POST на выходе отсутствует |
| **IPS — обычный XML** | XML без внешней сущности | `HTTP=200`, `WEB_W3_NORMAL`; POST/200 OK на выходе |

**Вывод:** XXE позволяет учебному серверному XML-парсеру прочитать содержимое локального файла Windows. В режиме IDS Suricata зарегистрировала признаки атаки, но не остановила её. В режиме IPS та же сигнатура с действием `drop` предотвратила прохождение вредоносного POST, при этом обычный XML-запрос сохранил работоспособность.

**Ограничение:** правило обнаруживает конкретную форму `application/x-www-form-urlencoded` и указанный набор признаков; оно не заменяет устранения причины XXE. Правильное исправление — безопасная конфигурация XML-парсера с запретом внешних сущностей / DTD там, где они не требуются. Для воспроизводимости необходимо контролировать файл-маркер, разрешения доступа и объём проверки тела запроса Suricata.

## 9. Завершение эксперимента

**Терминал — ВМ `lab-5-router`:**

```bash
sudo ls -l /etc/suricata/rules/web-w3*.rules
sudo lab5-suricata-mode off
sudo lab5-suricata-mode status
```

Сохранить `web-w3-ids.rules` и `web-w3-ips.rules` для эталонного пакета. При подготовке индивидуальных студенческих стендов не оставлять эти готовые сигнатуры в файле, который доступен студенту; студент разрабатывает собственную.

## 10. Перечень доказательных изображений

1. OFF — отличие нормального XML от XXE (рис. 1).
2. OFF — HTTP POST с сущностью (рис. 2).
3. IDS — получение содержимого файла и журнал `allowed` (рис. 3–4).
4. IPS — ошибка клиента, событие `blocked`, сравнение входа и выхода (рис. 5–8).
5. IPS — обычный XML и ответ 200 OK (рис. 9–10).

**Замечание по безопасности публикации:** исходный PCAP и сессионные cookie в архив не включены; значения cookie на опубликованных скриншотах скрыты там, где они были видны.


---

[К оглавлению](../README.md) · [Варианты](../common/variants_1_18.md) · [Стенд](../common/stand_preparation_IDS_IPS_SIEM.md) · [Правила Suricata](../guides/suricata_rules_guide.md)

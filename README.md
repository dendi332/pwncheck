# 🛡️ pwncheck

![tests](https://github.com/dendi332/pwncheck/actions/workflows/tests.yml/badge.svg)
![license](https://img.shields.io/badge/license-MIT-blue)
![python](https://img.shields.io/badge/python-3.10%2B-green)
![deps](https://img.shields.io/badge/dependencies-none-brightgreen)

Проверка пароля на утечки через [Have I Been Pwned](https://haveibeenpwned.com/Passwords)
по модели **k-anonymity** плюс оценка стойкости. Есть CLI и веб-версия в стиле SOC-дашборда.
Пароль **никогда не отправляется в сеть**.

**Демо:** https://dendi332.github.io/pwncheck/

![screenshot](docs/screenshot.png)

## Возможности

- Проверка на утечки: в сеть уходят только 5 первых символов SHA-1 хеша
- Оценка стойкости: энтропия со штрафами за повторы, последовательности (`abc`, `1234`),
  клавиатурные ряды (`qwerty`, `йцукен`), leet-замены (`p@ssw0rd`) и популярные пароли
- Оценка времени офлайн-подбора
- Генератор паролей (`secrets` в Python, `crypto.getRandomValues` в браузере)
- Пакетная проверка файла (пароли в выводе не показываются)
- Код возврата для скриптов и CI: `0` чисто, `1` найден в утечках, `2` ошибка
- Веб-версия с панелью Network Inspector, показывающей, что именно ушло в сеть
- Без внешних зависимостей, юнит-тесты работают без интернета

## Как это работает

    пароль "password"
       | SHA-1
       v
    5BAA6 | 1E4C9B93F3F0682250B6CF8331B7EE68FD8
      |              |
      | уходит       +-- остаётся на вашем компьютере
      v
    API возвращает ~800 суффиксов с префиксом 5BAA6
      v
    локальное сравнение -> найден 3 861 493 раза

- **k-anonymity:** по 5 символам сервер не может определить пароль, под префикс подходят сотни хешей.
- **Add-Padding:** в ответ добавляются фейковые записи, размер ответа не выдаёт результат.
- **getpass:** в CLI ввод скрыт и не попадает в историю shell.
- **Веб:** проверка утечек запускается только по кнопке, поэтому префиксы недонабранных паролей не уходят.
  CSP разрешает соединения только с `api.pwnedpasswords.com`.

## Установка и использование

    git clone https://github.com/dendi332/pwncheck.git
    cd pwncheck

    python3 pwncheck.py                       # интерактивно, ввод скрыт
    python3 pwncheck.py --offline             # только стойкость, без сети
    python3 pwncheck.py --generate --length 24
    python3 pwncheck.py --file passwords.txt  # пакетная проверка

Веб-версия: откройте `docs/index.html` или запустите `cd docs && python3 -m http.server 8000`.

## Тесты

    python3 -m unittest -v

## Ограничения

- Оценка стойкости эвристическая. Для продакшена используйте [zxcvbn](https://github.com/dropbox/zxcvbn).
- Время подбора рассчитано для сценария офлайн-атаки по быстрому хешу (10^10 попыток/сек).
- Словарь популярных паролей небольшой: основной источник истины это база HIBP.
- Проект учебный, не заменяет менеджер паролей.

## Лицензия

MIT, см. [LICENSE](LICENSE).

## Windows

Готовые `PwnCheck.exe` (окно) и `pwncheck-cli.exe` лежат в [Releases](../../releases).
Файлы не подписаны, поэтому SmartScreen может показать предупреждение.
Сверьте хеш с `SHA256SUMS.txt` или соберите сами: `pyinstaller --onefile --windowed pwncheck_gui.py`.

Из исходников: `py pwncheck_gui.py`.

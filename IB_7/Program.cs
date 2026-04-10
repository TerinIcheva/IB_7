using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace Lab7_KDF_PasswordStorage
{
    class Program
    {
        // Исходный код зачётной книжки
        private const string D = "2245221245103108";

        static void Main(string[] args)
        {
            Console.OutputEncoding = Encoding.UTF8;
            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.WriteLine("╔══════════════════════════════════════════════════════════════════════════════════╗");
            Console.WriteLine("║     Лабораторная работа №7: PBKDF2 vs BCrypt/Argon2 - Хранение паролей         ║");
            Console.WriteLine("╚══════════════════════════════════════════════════════════════════════════════════╝");
            Console.ResetColor();
            Console.WriteLine();

            // === ВЫЧИСЛЕНИЕ ПАРАМЕТРОВ ВАРИАНТА ===
            int LAST2 = GetLastDigits(D, 2);
            string LAST4_str = GetLastDigitsString(D, 4);
            int LAST4 = int.Parse(LAST4_str);
            int SUM = D.Sum(c => char.IsDigit(c) ? c - '0' : 0);
            int SEED = LAST4;

            int SALT_LEN = 12 + (LAST2 % 5);           // 12..16 байт
            int PBKDF2_ITER = 60000 + (SUM % 9) * 10000; // 60000..140000
            int N_USERS = 3 + (LAST2 % 3);              // 3..5 пользователей
            string PASSWORD_PREFIX = $"User{LAST2}_";

            // Вывод параметров
            PrintParameters(D, LAST2, LAST4_str, SUM, SEED, SALT_LEN, PBKDF2_ITER, N_USERS, PASSWORD_PREFIX);

            // === ЧАСТЬ 1: Бенчмарк скорости ===
            Console.WriteLine("═══════════════════════════════════════════════════════════════════════════════════");
            Console.WriteLine("Часть 1: Бенчмарк скорости хеширования");
            Console.WriteLine("═══════════════════════════════════════════════════════════════════════════════════");

            string testPassword = $"{PASSWORD_PREFIX}{LAST4_str}";
            byte[] testSalt = GenerateRandomBytes(SALT_LEN);

            RunBenchmark(testPassword, testSalt, PBKDF2_ITER);
            Console.WriteLine();

            // === ЧАСТЬ 2: Формат записи пользователя ===
            Console.WriteLine("═══════════════════════════════════════════════════════════════════════════════════");
            Console.WriteLine("Часть 2: Формат записи пользователя (PBKDF2)");
            Console.WriteLine("═══════════════════════════════════════════════════════════════════════════════════");

            var users = GenerateUsers(N_USERS, PASSWORD_PREFIX, LAST4_str, PBKDF2_ITER, SALT_LEN);
            string usersFile = $"users_{LAST4_str}.txt";
            SaveUsersToFile(users, usersFile);
            Console.WriteLine($"Создан файл пользователей: {usersFile}");
            Console.WriteLine();

            // Вывод записей пользователей
            Console.WriteLine("Записи пользователей:");
            foreach (var user in users)
            {
                Console.WriteLine($"  {user.Username}: scheme={user.StoredHash.Scheme}, " +
                                  $"iter={user.StoredHash.Iterations}, " +
                                  $"salt={user.StoredHash.Salt.Substring(0, Math.Min(16, user.StoredHash.Salt.Length))}..., " +
                                  $"hash={user.StoredHash.Hash.Substring(0, Math.Min(16, user.StoredHash.Hash.Length))}...");
            }
            Console.WriteLine();

            // Демонстрация верификации
            Console.WriteLine("Демонстрация верификации паролей:");
            foreach (var user in users.Take(3))
            {
                bool verified = VerifyPassword(user.Username, user.Password, user.StoredHash);
                Console.WriteLine($"  {user.Username}: {(verified ? "✓ ВЕРНО" : "✗ НЕВЕРНО")}");
            }
            Console.WriteLine();

            // Демонстрация неверного пароля
            Console.WriteLine("Демонстрация неверного пароля:");
            var firstUser = users[0];
            bool wrongVerified = VerifyPassword(firstUser.Username, "wrong_password", firstUser.StoredHash);
            Console.WriteLine($"  {firstUser.Username} (неверный пароль): {(wrongVerified ? "✓ ВЕРНО" : "✗ НЕВЕРНО")}");
            Console.WriteLine();

            // === ЧАСТЬ 3: Upgrade параметров ===
            Console.WriteLine("═══════════════════════════════════════════════════════════════════════════════════");
            Console.WriteLine("Часть 3: Upgrade параметров (автоматическое обновление при логине)");
            Console.WriteLine("═══════════════════════════════════════════════════════════════════════════════════");

            int PBKDF2_ITER_NEW = PBKDF2_ITER + 20000;
            DemonstrateUpgrade(users, PBKDF2_ITER, PBKDF2_ITER_NEW, SALT_LEN);
            Console.WriteLine();


                     Console.WriteLine("\n" + new string('═', 80));
            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.WriteLine("Программа завершена. Нажмите любую клавишу для выхода...");
            Console.ResetColor();
            Console.ReadKey();
        }

        #region Вспомогательные функции

        static int GetLastDigits(string number, int count)
        {
            string digits = new string(number.Where(char.IsDigit).ToArray());
            if (digits.Length < count)
                return int.Parse(digits.PadLeft(count, '0'));
            return int.Parse(digits.Substring(digits.Length - count));
        }

        static string GetLastDigitsString(string number, int count)
        {
            string digits = new string(number.Where(char.IsDigit).ToArray());
            if (digits.Length < count)
                return digits.PadLeft(count, '0');
            return digits.Substring(digits.Length - count);
        }

        static void PrintParameters(string D, int LAST2, string LAST4_str, int SUM, int SEED,
                                     int SALT_LEN, int PBKDF2_ITER, int N_USERS, string PASSWORD_PREFIX)
        {
            Console.ForegroundColor = ConsoleColor.Magenta;
            Console.WriteLine("═══════════════════════════════════════════════════════════════════════════════════");
            Console.WriteLine("Параметры варианта (на основе кода зачётной книжки)");
            Console.WriteLine("═══════════════════════════════════════════════════════════════════════════════════");
            Console.ResetColor();
            Console.WriteLine($"Код зачётной книжки (D):     {D}");
            Console.WriteLine($"LAST2 (последние 2 цифры):    {LAST2}");
            Console.WriteLine($"LAST4 (последние 4 цифры):    {LAST4_str}");
            Console.WriteLine($"SUM (сумма всех цифр):        {SUM}");
            Console.WriteLine($"SEED (число LAST4):           {SEED}");
            Console.WriteLine();
            Console.WriteLine($"SALT_LEN (длина соли):        {SALT_LEN} байт (12 + {LAST2} mod 5)");
            Console.WriteLine($"PBKDF2_ITER (итераций):       {PBKDF2_ITER} (60000 + {SUM % 9} * 10000)");
            Console.WriteLine($"N_USERS (количество пользователей): {N_USERS} (3 + {LAST2} mod 3)");
            Console.WriteLine($"PASSWORD_PREFIX:              {PASSWORD_PREFIX}");
            Console.WriteLine();
        }

        static byte[] GenerateRandomBytes(int length)
        {
            byte[] bytes = new byte[length];
            using (var rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(bytes);
            }
            return bytes;
        }

        // Конвертация byte[] в hex строку (совместимо с .NET Framework)
        static string BytesToHex(byte[] bytes)
        {
            StringBuilder sb = new StringBuilder(bytes.Length * 2);
            foreach (byte b in bytes)
            {
                sb.Append(b.ToString("x2"));
            }
            return sb.ToString();
        }

        // Конвертация hex строки в byte[] (совместимо с .NET Framework)
        static byte[] HexToBytes(string hex)
        {
            int length = hex.Length;
            byte[] bytes = new byte[length / 2];
            for (int i = 0; i < length; i += 2)
            {
                bytes[i / 2] = Convert.ToByte(hex.Substring(i, 2), 16);
            }
            return bytes;
        }

        #endregion

        #region Часть 1: Бенчмарк скорости

        static void RunBenchmark(string password, byte[] salt, int iterations)
        {
            Console.WriteLine($"Тестовый пароль: {password}");
            Console.WriteLine($"Длина соли: {salt.Length} байт");
            Console.WriteLine($"Итераций PBKDF2: {iterations}");
            Console.WriteLine();
            Console.WriteLine("┌────────────────────────┬──────────────┬──────────────┬──────────────┬─────────────────┐");
            Console.WriteLine("│ Операция               │     Замер 1  │     Замер 2  │     Замер 3  │   Среднее (мс)  │");
            Console.WriteLine("├────────────────────────┼──────────────┼──────────────┼──────────────┼─────────────────┤");

            // SHA-256 (один проход)
            double sha256Avg = MeasureSha256(password, 3);
            Console.WriteLine($"│ SHA-256 (один проход)   │{FormatTimeCell(sha256Avg)}│");

            // PBKDF2 с заданным числом итераций
            double pbkdf2Avg = MeasurePbkdf2(password, salt, iterations, 3);
            Console.WriteLine($"│ PBKDF2 (iter={iterations}) │{FormatTimeCell(pbkdf2Avg)}│");

            Console.WriteLine("└────────────────────────┴──────────────┴──────────────┴──────────────┴─────────────────┘");
            Console.WriteLine();
            Console.WriteLine($"Вывод: PBKDF2 медленнее SHA-256 в {(pbkdf2Avg / sha256Avg):F1} раз");
            Console.WriteLine("       (это хорошо — замедление затрудняет перебор паролей)");
        }

        static double MeasureSha256(string password, int runs)
        {
            var times = new List<double>();
            for (int r = 0; r < runs; r++)
            {
                var sw = Stopwatch.StartNew();
                using (var sha256 = SHA256.Create())
                {
                    byte[] bytes = Encoding.ASCII.GetBytes(password);
                    sha256.ComputeHash(bytes);
                }
                sw.Stop();
                times.Add(sw.Elapsed.TotalMilliseconds);
            }
            return times.Average();
        }

        static double MeasurePbkdf2(string password, byte[] salt, int iterations, int runs)
        {
            var times = new List<double>();
            byte[] passwordBytes = Encoding.ASCII.GetBytes(password);

            for (int r = 0; r < runs; r++)
            {
                var sw = Stopwatch.StartNew();
                using (var pbkdf2 = new Rfc2898DeriveBytes(passwordBytes, salt, iterations))
                {
                    pbkdf2.GetBytes(32);
                }
                sw.Stop();
                times.Add(sw.Elapsed.TotalMilliseconds);
            }
            return times.Average();
        }

        static string FormatTimeCell(double timeMs)
        {
            if (timeMs < 1)
                return $"{timeMs * 1000,12:F2} мкс│";
            return $"{timeMs,12:F2} мс │";
        }

        #endregion

        #region Часть 2: PBKDF2 хеширование и верификация

        static string HashPasswordPbkdf2(string password, byte[] salt, int iterations)
        {
            byte[] passwordBytes = Encoding.ASCII.GetBytes(password);
            using (var pbkdf2 = new Rfc2898DeriveBytes(passwordBytes, salt, iterations))
            {
                byte[] hash = pbkdf2.GetBytes(32);
                return BytesToHex(hash);
            }
        }

        static bool VerifyPasswordPbkdf2(string password, byte[] salt, int iterations, string expectedHash)
        {
            string computedHash = HashPasswordPbkdf2(password, salt, iterations);
            return FixedTimeEquals(computedHash, expectedHash);
        }

        static bool FixedTimeEquals(string str1, string str2)
        {
            if (str1.Length != str2.Length)
                return false;

            int result = 0;
            for (int i = 0; i < str1.Length; i++)
            {
                result |= str1[i] ^ str2[i];
            }
            return result == 0;
        }

        static List<UserRecord> GenerateUsers(int count, string prefix, string last4, int iterations, int saltLen)
        {
            var users = new List<UserRecord>();
            for (int i = 1; i <= count; i++)
            {
                string username = $"{prefix}{i}";
                string password = $"{prefix}{last4}_{i}";
                byte[] salt = GenerateRandomBytes(saltLen);
                string hash = HashPasswordPbkdf2(password, salt, iterations);

                users.Add(new UserRecord
                {
                    Username = username,
                    Password = password, // для демонстрации, в реальной системе не хранить!
                    StoredHash = new StoredPasswordHash
                    {
                        Scheme = "pbkdf2",
                        Version = 1,
                        Iterations = iterations,
                        Salt = BytesToHex(salt),
                        Hash = hash
                    }
                });
            }
            return users;
        }

        static bool VerifyPassword(string username, string plainPassword, StoredPasswordHash storedHash)
        {
            byte[] salt = HexToBytes(storedHash.Salt);
            string computedHash = HashPasswordPbkdf2(plainPassword, salt, storedHash.Iterations);
            return FixedTimeEquals(computedHash, storedHash.Hash);
        }

        static void SaveUsersToFile(List<UserRecord> users, string filename)
        {
            using (var writer = new StreamWriter(filename, false, Encoding.ASCII))
            {
                writer.WriteLine("# User Records - DO NOT COMMIT TO VERSION CONTROL");
                writer.WriteLine($"# Generated: {DateTime.Now}");
                writer.WriteLine("# Format: username|scheme|version|iterations|salt|hash");
                writer.WriteLine("#" + new string('-', 80));

                foreach (var user in users)
                {
                    writer.WriteLine($"{user.Username}|{user.StoredHash.Scheme}|{user.StoredHash.Version}|" +
                                    $"{user.StoredHash.Iterations}|{user.StoredHash.Salt}|{user.StoredHash.Hash}");
                }
            }
        }

        #endregion

        #region Часть 3: Upgrade параметров

        static void DemonstrateUpgrade(List<UserRecord> users, int oldIterations, int newIterations, int saltLen)
        {
            Console.WriteLine($"Текущая политика: iterations = {oldIterations}");
            Console.WriteLine($"Новая политика: iterations = {newIterations}");
            Console.WriteLine();
            Console.WriteLine("--- Демонстрация обновления хеша при успешном входе ---");

            var testUser = users[0];
            Console.WriteLine($"Пользователь: {testUser.Username}");
            Console.WriteLine($"  До входа: scheme={testUser.StoredHash.Scheme}, " +
                              $"iterations={testUser.StoredHash.Iterations}, version={testUser.StoredHash.Version}");

            // Симулируем успешный вход
            bool passwordCorrect = VerifyPassword(testUser.Username, testUser.Password, testUser.StoredHash);

            if (passwordCorrect && testUser.StoredHash.Iterations < newIterations)
            {
                Console.WriteLine("  ✓ Пароль верный, требуется обновление хеша");

                // Обновляем хеш с новыми параметрами
                byte[] newSalt = GenerateRandomBytes(saltLen);
                string newHash = HashPasswordPbkdf2(testUser.Password, newSalt, newIterations);

                testUser.StoredHash.Iterations = newIterations;
                testUser.StoredHash.Salt = BytesToHex(newSalt);
                testUser.StoredHash.Hash = newHash;
                testUser.StoredHash.Version = 2;

                Console.WriteLine($"  После входа: scheme={testUser.StoredHash.Scheme}, " +
                                  $"iterations={testUser.StoredHash.Iterations}, version={testUser.StoredHash.Version}");
            }

            Console.WriteLine();
            Console.WriteLine("Вывод: При входе пользователя с устаревшими параметрами хеш автоматически обновляется.");
        }

        #endregion

       

    }

    #region Модели данных

    public class StoredPasswordHash
    {
        public string Scheme { get; set; } = "pbkdf2";
        public int Version { get; set; } = 1;
        public int Iterations { get; set; }
        public string Salt { get; set; } = "";
        public string Hash { get; set; } = "";
    }

    public class UserRecord
    {
        public string Username { get; set; } = "";
        public string Password { get; set; } = ""; // Только для демонстрации!
        public StoredPasswordHash StoredHash { get; set; } = new StoredPasswordHash();
    }

    #endregion
}
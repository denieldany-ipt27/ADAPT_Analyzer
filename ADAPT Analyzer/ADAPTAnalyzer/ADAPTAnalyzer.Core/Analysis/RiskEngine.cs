using ADAPTAnalyzer.Core.Models;

namespace ADAPTAnalyzer.Core.Analysis;

public class RiskEngine
{
    public double CalculateUserRisk(
        AdUser user,
        bool hasAttackPath,
        bool isPrivileged,
        bool hasScadaPath)
    {
        if (!user.Enabled)
            return 0.0;

        double privilegeExposure = isPrivileged ? 1.0 : 0.0;
        double serviceAccountRisk = user.IsServiceAccount ? 1.0 : 0.0;
        double kerberoastRisk = user.IsKerberoastable ? 1.0 : 0.0;
        double passwordWeakness = GetPasswordWeakness(user);
        double attackPathRisk = hasAttackPath ? 1.0 : 0.0;
        double scadaExposure = hasScadaPath ? 1.0 : 0.0;

        double risk =
            0.20 * privilegeExposure +
            0.20 * serviceAccountRisk +
            0.25 * kerberoastRisk +
            0.15 * passwordWeakness +
            0.10 * attackPathRisk +
            0.10 * scadaExposure;

        return Math.Round(Math.Min(risk, 1.0), 2);
    }

    public RiskLevel GetRiskLevel(double score)
    {
        if (score >= 0.75)
            return RiskLevel.Critical;

        if (score >= 0.50)
            return RiskLevel.High;

        if (score >= 0.25)
            return RiskLevel.Medium;

        return RiskLevel.Low;
    }

    public List<string> GetRiskFactors(
        AdUser user,
        bool hasAttackPath,
        bool isPrivileged,
        bool hasScadaPath)
    {
        var factors = new List<string>();

        if (!user.Enabled)
        {
            factors.Add("Обліковий запис вимкнений.");
            return factors;
        }

        if (isPrivileged)
            factors.Add("Обліковий запис має прямий або непрямий зв’язок із привілейованою групою.");

        if (user.IsServiceAccount)
            factors.Add("Обліковий запис має ознаки сервісного акаунта.");

        if (user.IsKerberoastable)
            factors.Add("Обліковий запис має SPN і може бути ціллю Kerberoasting.");

        if (user.PasswordNeverExpires)
            factors.Add("Пароль облікового запису не має строку дії.");

        if (user.PasswordNotRequired)
            factors.Add("Для облікового запису не вимагається пароль.");

        if (hasAttackPath)
            factors.Add("Існує потенційний шлях ескалації до привілейованої або критичної цілі.");

        if (hasScadaPath)
            factors.Add("Існує потенційний шлях до критичного SCADA-ресурсу.");

        if (factors.Count == 0)
            factors.Add("Критичних ризиків не виявлено.");

        return factors;
    }

    private static double GetPasswordWeakness(AdUser user)
    {
        double score = 0;

        if (user.PasswordNeverExpires)
            score += 0.7;

        if (user.PasswordNotRequired)
            score += 0.3;

        return Math.Min(score, 1.0);
    }
}
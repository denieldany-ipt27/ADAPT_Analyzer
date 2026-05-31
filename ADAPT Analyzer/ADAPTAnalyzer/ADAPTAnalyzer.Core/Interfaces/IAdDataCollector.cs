using ADAPTAnalyzer.Core.Models;

namespace ADAPTAnalyzer.Core.Interfaces;

public interface IAdDataCollector
{
    Task<IReadOnlyList<AdUser>> GetUsersAsync();
    Task<IReadOnlyList<AdGroup>> GetGroupsAsync();
    Task<IReadOnlyList<AdComputer>> GetComputersAsync();
}
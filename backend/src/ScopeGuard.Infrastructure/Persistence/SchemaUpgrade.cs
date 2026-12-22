using Microsoft.EntityFrameworkCore;

namespace ScopeGuard.Infrastructure.Persistence;

/// <summary>EnsureCreated não altera um banco existente: tabelas novas entram aqui.</summary>
public static class SchemaUpgrade
{
    public static void EnsureRepeaterTables(DbContext db)
    {
        // o DDL vem do próprio modelo, para o banco antigo ficar igual a um novo
        foreach (string statement in db.Database.GenerateCreateScript()
                     .Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                     .Where(s => s.Contains("\"Repeater", StringComparison.Ordinal)))
        {
            db.Database.ExecuteSqlRaw(statement
                .Replace("CREATE TABLE ", "CREATE TABLE IF NOT EXISTS ", StringComparison.Ordinal)
                .Replace("CREATE INDEX ", "CREATE INDEX IF NOT EXISTS ", StringComparison.Ordinal));
        }
    }
}

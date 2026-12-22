using Microsoft.EntityFrameworkCore;
using ScopeGuard.Domain.Entities;

namespace ScopeGuard.Infrastructure.Persistence;

public sealed class ScopeGuardDbContext(DbContextOptions<ScopeGuardDbContext> options) : DbContext(options)
{
    public DbSet<Project> Projects => Set<Project>();
    public DbSet<ScopeRule> ScopeRules => Set<ScopeRule>();
    public DbSet<SessionProfile> Sessions => Set<SessionProfile>();
    public DbSet<DiscoveredEndpoint> Endpoints => Set<DiscoveredEndpoint>();
    public DbSet<Finding> Findings => Set<Finding>();
    public DbSet<ScanSnapshot> Snapshots => Set<ScanSnapshot>();
    public DbSet<RepeaterTab> RepeaterTabs => Set<RepeaterTab>();
    public DbSet<RepeaterExchange> RepeaterExchanges => Set<RepeaterExchange>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<Project>(e =>
        {
            e.HasKey(x => x.Id);
            e.HasMany(x => x.ScopeRules).WithOne().HasForeignKey(r => r.ProjectId).OnDelete(DeleteBehavior.Cascade);
            e.HasMany(x => x.Sessions).WithOne().HasForeignKey(s => s.ProjectId).OnDelete(DeleteBehavior.Cascade);
            e.HasMany(x => x.Endpoints).WithOne().HasForeignKey(ep => ep.ProjectId).OnDelete(DeleteBehavior.Cascade);
            e.HasMany(x => x.Findings).WithOne().HasForeignKey(f => f.ProjectId).OnDelete(DeleteBehavior.Cascade);
            e.HasMany(x => x.Snapshots).WithOne().HasForeignKey(sn => sn.ProjectId).OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<ScopeRule>().HasKey(x => x.Id);
        modelBuilder.Entity<SessionProfile>().HasKey(x => x.Id);
        modelBuilder.Entity<DiscoveredEndpoint>().HasKey(x => x.Id);
        modelBuilder.Entity<Finding>().HasKey(x => x.Id);
        modelBuilder.Entity<ScanSnapshot>().HasKey(x => x.Id);
        modelBuilder.Entity<RepeaterTab>(e =>
        {
            e.HasKey(x => x.Id);
            e.HasOne<Project>().WithMany().HasForeignKey(t => t.ProjectId).OnDelete(DeleteBehavior.Cascade);
        });
        modelBuilder.Entity<RepeaterExchange>(e =>
        {
            e.HasKey(x => x.Id);
            e.HasOne<RepeaterTab>().WithMany().HasForeignKey(x => x.TabId).OnDelete(DeleteBehavior.Cascade);
        });
    }
}

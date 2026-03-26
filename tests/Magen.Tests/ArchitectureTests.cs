using ArchUnitNET.Domain;
using ArchUnitNET.Loader;
using ArchUnitNET.Fluent;
using ArchUnitNET.xUnit;
using Xunit;
using static ArchUnitNET.Fluent.ArchRuleDefinition;
using Magen.Inspection;
using Magen.Traffic;

namespace Magen.CoreService.Tests
{
    public class ArchitectureTests
    {
        private static readonly Architecture Architecture = new ArchLoader()
            .LoadAssemblies(
                typeof(Magen.Inspection.DependencyInjection).Assembly,
                typeof(Magen.Traffic.DependencyInjection).Assembly,
                typeof(Magen.Shared.Inspection.IPipelineOrchestrator).Assembly)
            .Build();

        [Fact]
        public void InspectionModule_ShouldNotDependOn_TrafficModule()
        {
            var inspectionLayer = Types().That().ResideInAssembly(typeof(Magen.Inspection.DependencyInjection).Assembly).As("Inspection Module");
            var trafficLayer = Types().That().ResideInAssembly(typeof(Magen.Traffic.DependencyInjection).Assembly).As("Traffic Module");

            var rule = Classes().That().Are(inspectionLayer)
                .Should().NotDependOnAny(trafficLayer);

            rule.Check(Architecture);
        }

        [Fact]
        public void TrafficModule_ShouldNotDependOn_InspectionModule()
        {
            var inspectionLayer = Types().That().ResideInAssembly(typeof(Magen.Inspection.DependencyInjection).Assembly).As("Inspection Module");
            var trafficLayer = Types().That().ResideInAssembly(typeof(Magen.Traffic.DependencyInjection).Assembly).As("Traffic Module");

            var rule = Classes().That().Are(trafficLayer)
                .Should().NotDependOnAny(inspectionLayer);

            rule.Check(Architecture);
        }

        [Fact]
        public void SharedModule_ShouldNotDependOn_ImplementationModules()
        {
            var sharedLayer = Types().That().ResideInAssembly(typeof(Magen.Shared.Inspection.IPipelineOrchestrator).Assembly).As("Shared Module");
            var inspectionLayer = Types().That().ResideInAssembly(typeof(Magen.Inspection.DependencyInjection).Assembly).As("Inspection Module");
            var trafficLayer = Types().That().ResideInAssembly(typeof(Magen.Traffic.DependencyInjection).Assembly).As("Traffic Module");

            var rule = Classes().That().Are(sharedLayer)
                .Should().NotDependOnAny(inspectionLayer)
                .AndShould().NotDependOnAny(trafficLayer);

            rule.Check(Architecture);
        }
    }
}

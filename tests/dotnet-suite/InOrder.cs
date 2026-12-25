// =============================================================================
// InOrder.cs - xunit's own test framework with one switch set, so that a log can be read: xunit hands its messages ("this test began", "this one ended") to a thread that prints them when it comes to it, and a line that a test prints itself
// (Heard.cs) may then stand before the line that its test began with, among the lines of the one before it. With the switch xunit prints on the thread of the test, and what stands between a test's two lines is that test's.
//
// The project names this class in the assembly's TestFramework attribute; xunit's console finds it there. Nothing else is changed: which tests there are, how they run and what passes is xunit's.
// =============================================================================
using System.Collections.Generic;
using System.Reflection;
using Xunit.Abstractions;
using Xunit.Sdk;

namespace HttpAsm.DotNetSuite
{
    /// <summary>xunit's framework, whose messages come in the order in which things happen (this file's header).</summary>
    public class InOrder : XunitTestFramework
    {
        /// <summary>Made by xunit's console, by the name in the assembly's attribute.</summary>
        /// <param name="messageSink">Where xunit's own diagnostics go.</param>
        public InOrder(IMessageSink messageSink) : base(messageSink)
        {
        }

        /// <summary>xunit's executor with the switch.</summary>
        /// <param name="assemblyName">The tests' assembly.</param>
        /// <returns>It.</returns>
        protected override ITestFrameworkExecutor CreateExecutor(AssemblyName assemblyName) => new Executor(assemblyName, SourceInformationProvider, DiagnosticMessageSink);

        /// <summary>xunit's executor, which sets the switch before it runs anything.</summary>
        private sealed class Executor : XunitTestFrameworkExecutor
        {
            /// <summary>As xunit's.</summary>
            /// <param name="assemblyName">The tests' assembly.</param>
            /// <param name="sourceInformationProvider">Where a test stands in its file: nobody asks here.</param>
            /// <param name="diagnosticMessageSink">Where xunit's own diagnostics go.</param>
            public Executor(AssemblyName assemblyName, ISourceInformationProvider sourceInformationProvider, IMessageSink diagnosticMessageSink) : base(assemblyName, sourceInformationProvider, diagnosticMessageSink)
            {
            }

            /// <summary>Runs the tests, each message on the thread that has it to say.</summary>
            /// <param name="testCases">The tests.</param>
            /// <param name="executionMessageSink">xunit's console.</param>
            /// <param name="executionOptions">What the console chose, to which the switch is added.</param>
            protected override void RunTestCases(IEnumerable<IXunitTestCase> testCases, IMessageSink executionMessageSink, ITestFrameworkExecutionOptions executionOptions)
            {
                // (the name that TestFrameworkOptionsReadWriteExtensions.SetSynchronousMessageReporting writes; that extension is of xunit's runners, which a test assembly does not refer to)
                executionOptions.SetValue("xunit.execution.SynchronousMessageReporting", true);
                base.RunTestCases(testCases, executionMessageSink, executionOptions);
            }
        }
    }
}

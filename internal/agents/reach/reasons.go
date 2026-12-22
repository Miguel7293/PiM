package reach

import "github.com/Miguel7293/PiM/internal/sourcescan"

// These are all the values of findings.Usage.Reason that the agent writes. They
// are stored and translated by the web interface: do not rename them.

// Reasons of findings.UsageUnknown.
const (
	// SourceDisabled: the user asked not to read the source code.
	SourceDisabled = "source_disabled"
	// TargetUnreadable: the project could not be opened.
	TargetUnreadable = "target_unreadable"
	// NoSourceCode: there is no JavaScript or TypeScript besides tests.
	NoSourceCode = "no_source_code"
	// VersionUnresolved: the code imports the package, or one that brings it, but
	// it is not known which of the installed versions it gets.
	VersionUnresolved = "version_unresolved"
	// BuiltinName: the code imports a module of Node.js with the same name as the
	// package. Node.js loads its own; a bundler may load the package.
	BuiltinName = "builtin_name"
	// UndeclaredImport: the code imports a package that brings this one and that
	// no package.json declares.
	UndeclaredImport = "undeclared_import"
	// DependenciesUnknown: the code imports other packages, and nothing says all
	// that they load. There is no lockfile, or it is one that leaves out the peer
	// dependencies, as those of Yarn and npm 6 do.
	DependenciesUnknown = "dependencies_unknown"
	// ImplicitUse: compilers or other packages load this package, or one that
	// brings it, without the code naming it.
	ImplicitUse = "implicit_use"
	// NameMentioned: nothing imports the package, but its name, or that of its
	// command, is in the code, a script or a configuration file.
	NameMentioned = "name_mentioned"
	// DependencyMentioned is NameMentioned for a direct dependency that brings
	// the package, or for the command of any dependency that does.
	DependencyMentioned = "dependency_mentioned"
	// ScanIncomplete: a limit of size, number or time was reached.
	ScanIncomplete = "scan_incomplete"
	// CodeUnreadable: a file or folder could not be read or parsed.
	CodeUnreadable = "code_unreadable"
	// CodeUnsupported: there is code in a format that is not analysed.
	CodeUnsupported = "code_unsupported"
	// DynamicLoading: the code loads modules that cannot be named.
	DynamicLoading = "dynamic_loading"
	// OutputFolder: a folder with the name of a build output was not read, and
	// nothing shows that it is generated.
	OutputFolder = "output_folder"
	// LocalPackage: a dependency is a folder that was not read.
	LocalPackage = "local_package"
	// ManifestUnreadable: a package.json could not be read.
	ManifestUnreadable = "manifest_unreadable"
	// ScriptCommand: a script runs a command and the lockfile does not say which
	// package it belongs to.
	ScriptCommand = "script_command"
)

// Reasons of findings.PackageUsed when the vulnerable functions are known. If
// they are not, there is no reason and no function.
const (
	// FunctionNotSeen: every use of the package was followed and none is of a
	// vulnerable function.
	FunctionNotSeen = "function_not_seen"
	// FunctionNotTraceable: the package is used in a way that cannot be followed,
	// so a vulnerable function may be called.
	FunctionNotTraceable = "function_not_traceable"
)

// Reasons of findings.NotFound when there are uses that do not count. Without
// them there is no reason.
const (
	// TestsOnly: only tests import the package or one that brings it.
	TestsOnly = "tests_only"
	// TypesOnly: only its types are imported.
	TypesOnly = "types_only"
	// TestsAndTypesOnly: both.
	TestsAndTypesOnly = "tests_and_types_only"
)

// gapReasons groups the reasons of sourcescan, from the most to the least
// important to tell the user.
var gapReasons = []struct {
	reason string
	gaps   []string
}{
	{ScanIncomplete, []string{sourcescan.ScanTimeout, sourcescan.TooManyFiles, sourcescan.TooManyEntries,
		sourcescan.TooManyBytes, sourcescan.TooManyResults, sourcescan.FolderTooDeep, sourcescan.FileTooLarge, sourcescan.FileTimeout}},
	{CodeUnsupported, []string{sourcescan.UnsupportedFile, sourcescan.HTMLScript, sourcescan.UnsupportedEncoding}},
	{DynamicLoading, []string{"dynamic_require", "dynamic_import", "require_escapes", "amd_define", "code_eval",
		"file_load", sourcescan.EmbeddedModule, sourcescan.SpecifierTooLong}},
}

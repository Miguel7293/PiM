package main

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// compatible are the licenses reviewed as compatible with the AGPL-3.0 of PiM.
// Any other license stops the generator, so that a person looks at it.
var compatible = map[string]bool{
	"Apache-2.0":                     true,
	"Apache-2.0 OR MIT":              true,
	"Apache-2.0 WITH LLVM-exception": true,
	"BSD-2-Clause":                   true,
	"BSD-3-Clause":                   true,
	"CC0-1.0":                        true,
	"GPL-3.0":                        true, // section 13 of both licenses
	"ISC":                            true,
	"MIT":                            true,
	"MITRE terms of use":             true,
	"MPL-2.0":                        true, // section 3.3
	"OFL-1.1":                        true, // fonts, aggregated
	"Public domain":                  true,
	"Unlicense":                      true,
	"WTFPL":                          true,
}

// classify names the licenses whose text is in a license file.
func classify(text string) ([]string, error) {
	t := strings.ToLower(strings.Join(strings.Fields(text), " "))
	has := func(parts ...string) bool {
		for _, part := range parts {
			if !strings.Contains(t, part) {
				return false
			}
		}
		return true
	}
	var found []string
	add := func(name string, ok bool) {
		if ok {
			found = append(found, name)
		}
	}
	add("Apache-2.0", has("apache license version 2.0", "terms and conditions for use, reproduction"))
	bsd := has("redistribution and use in source and binary forms", "redistributions in binary form must reproduce")
	add("BSD-2-Clause", bsd && !has("neither the name"))
	add("BSD-3-Clause", bsd && has("neither the name"))
	add("ISC", has("permission to use, copy, modify, and/or distribute this software for any purpose"))
	add("MIT", has("permission is hereby granted, free of charge", "the above copyright notice and this permission notice shall be included"))
	add("MITRE terms of use", has("mitre", "hereby grants you a non-exclusive, royalty-free license", "reproduce mitre"))
	add("MPL-2.0", has("mozilla public license version 2.0", "covered software"))
	add("OFL-1.1", has("sil open font license version 1.1", "permission & conditions"))
	add("Public domain", has("sqlite is public domain"))
	if len(found) == 0 {
		return nil, fmt.Errorf("unrecognized license text: %.80q", t)
	}
	return found, nil
}

// expression joins license names after checking that all were reviewed.
func expression(names []string) (string, error) {
	names = slices.Clone(names)
	slices.Sort(names)
	names = slices.Compact(names)
	if len(names) == 0 {
		return "", fmt.Errorf("no license")
	}
	for i, name := range names {
		if !compatible[name] {
			return "", fmt.Errorf("license %q has not been reviewed for compatibility with AGPL-3.0", name)
		}
		if len(names) > 1 && strings.Contains(name, " OR ") {
			names[i] = "(" + name + ")"
		}
	}
	return strings.Join(names, " AND "), nil
}

var (
	hasNotice = regexp.MustCompile(`(?i)copyright\s*(\(c\)|©|[0-9]{4})|copyright [a-z]+ [a-z]+\. mit license|@license`)
	// Most files only point to the license file, which is already included.
	isPointer = regexp.MustCompile(`(?i)found in\s+the\s+LICENSE`)
	comments  = regexp.MustCompile(`(?m)(?:^[ \t]*//.*\n)+|/\*(?s:.*?)\*/`)
	marker    = regexp.MustCompile(`(?m)^[ \t]*(?://+|/\*+!?|\*+/|\*)?[ \t]?`)
)

// wantsNotice says if a comment carries a notice of its own.
func wantsNotice(comment string) bool {
	return hasNotice.MatchString(comment) && !(len(comment) < 700 && isPointer.MatchString(comment))
}

// commentNotices returns the comments with a notice in C, assembly or
// JavaScript source.
func commentNotices(source string) []string {
	var out []string
	for _, c := range comments.FindAllString(source, -1) {
		if c = strings.TrimSuffix(c, "*/"); wantsNotice(c) {
			out = append(out, marker.ReplaceAllString(c, ""))
		}
	}
	return out
}

// referenced are licenses that source comments name. They are listed next to
// the license of the component and never merged into it: many of these comments
// come from system headers that a generator turned into Go constants.
var referenced = []struct {
	name string
	text *regexp.Regexp
}{
	{"APSL-1.1", regexp.MustCompile(`Apple Public Source License\s+Version 1\.1`)},
	{"APSL-2.0", regexp.MustCompile(`Apple Public Source License\s+Version 2\.0`)},
	{"GPL-3.0-or-later WITH GCC-exception-3.1", regexp.MustCompile(`(?s)GNU General Public License.*GCC Runtime Library Exception`)},
	{"LGPL-2.1-or-later", regexp.MustCompile(`(?s)GNU Lesser General Public\s+License.*version 2\.1`)},
}

var otherCopyleft = regexp.MustCompile(`(?i)(GNU (Lesser |Library |Affero )?General Public|Mozilla Public|Apple Public Source|Eclipse Public|Common Development and Distribution)\s+License`)

// references names the licenses a source comment refers to. A copyleft license
// outside the reviewed list is an error.
func references(notice string) ([]string, error) {
	var out []string
	for _, r := range referenced {
		if r.text.MatchString(notice) {
			out = append(out, r.name)
		}
	}
	if len(out) == 0 && otherCopyleft.MatchString(notice) {
		return nil, fmt.Errorf("source comment names a license that has not been reviewed: %.300q", notice)
	}
	return out, nil
}

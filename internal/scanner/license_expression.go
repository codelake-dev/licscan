package scanner

import "strings"

type licenseExpressionNode struct {
	op          string
	license     string
	left, right *licenseExpressionNode
}

type licenseExpressionParser struct {
	tokens []string
	pos    int
}

// EvaluateLicenseExpression evaluates an SPDX expression with a numeric rank
// per license. OR selects the lowest-ranked alternative; AND selects the
// highest-ranked requirement. It also returns the license that determined the
// result, which callers can use in diagnostics.
func EvaluateLicenseExpression(expression string, rank func(string) int) (int, string, bool) {
	p := newLicenseExpressionParser(expression)
	if p == nil {
		return 0, "", false
	}
	root := p.parseOr()
	if root == nil || p.pos != len(p.tokens) {
		return 0, "", false
	}
	return evaluateLicenseExpressionNode(root, rank)
}

// NewLicenses expands every license identifier in an SPDX expression while
// retaining each identifier's individual risk classification.
func NewLicenses(expression, source string) []License {
	p := newLicenseExpressionParser(expression)
	if p == nil {
		return nil
	}
	root := p.parseOr()
	if root == nil || p.pos != len(p.tokens) {
		return []License{NewLicense(strings.TrimSpace(expression), source)}
	}

	seen := make(map[string]bool)
	licenses := make([]License, 0)
	var collect func(*licenseExpressionNode)
	collect = func(node *licenseExpressionNode) {
		if node.op != "" {
			collect(node.left)
			collect(node.right)
			return
		}
		if !seen[node.license] {
			seen[node.license] = true
			licenses = append(licenses, NewLicense(node.license, source))
		}
	}
	collect(root)
	return licenses
}

func newLicenseExpressionParser(expression string) *licenseExpressionParser {
	expression = strings.NewReplacer("(", " ( ", ")", " ) ").Replace(expression)
	tokens := strings.Fields(expression)
	if len(tokens) == 0 {
		return nil
	}
	return &licenseExpressionParser{tokens: tokens}
}

func (p *licenseExpressionParser) parseOr() *licenseExpressionNode {
	left := p.parseAnd()
	for left != nil && p.accept("OR") {
		right := p.parseAnd()
		if right == nil {
			return nil
		}
		left = &licenseExpressionNode{op: "OR", left: left, right: right}
	}
	return left
}

func (p *licenseExpressionParser) parseAnd() *licenseExpressionNode {
	left := p.parsePrimary()
	for left != nil && p.accept("AND") {
		right := p.parsePrimary()
		if right == nil {
			return nil
		}
		left = &licenseExpressionNode{op: "AND", left: left, right: right}
	}
	return left
}

func (p *licenseExpressionParser) parsePrimary() *licenseExpressionNode {
	if p.pos >= len(p.tokens) {
		return nil
	}
	if p.accept("(") {
		node := p.parseOr()
		if node == nil || !p.accept(")") {
			return nil
		}
		return node
	}

	license := p.tokens[p.pos]
	if license == ")" || license == "AND" || license == "OR" || license == "WITH" {
		return nil
	}
	p.pos++
	if p.accept("WITH") {
		if p.pos >= len(p.tokens) {
			return nil
		}
		license += " WITH " + p.tokens[p.pos]
		p.pos++
	}
	return &licenseExpressionNode{license: license}
}

func (p *licenseExpressionParser) accept(token string) bool {
	if p.pos >= len(p.tokens) || p.tokens[p.pos] != token {
		return false
	}
	p.pos++
	return true
}

func evaluateLicenseExpressionNode(node *licenseExpressionNode, rank func(string) int) (int, string, bool) {
	if node.op == "" {
		return rank(node.license), node.license, true
	}
	leftRank, leftLicense, ok := evaluateLicenseExpressionNode(node.left, rank)
	if !ok {
		return 0, "", false
	}
	rightRank, rightLicense, ok := evaluateLicenseExpressionNode(node.right, rank)
	if !ok {
		return 0, "", false
	}
	if node.op == "OR" {
		if leftRank <= rightRank {
			return leftRank, leftLicense, true
		}
		return rightRank, rightLicense, true
	}
	if leftRank >= rightRank {
		return leftRank, leftLicense, true
	}
	return rightRank, rightLicense, true
}

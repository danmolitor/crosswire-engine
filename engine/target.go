package engine

// Target is what a Verify run is pointed at — the subject(s) the applicable
// contracts need to address. It is a small string map rather than a fixed
// struct so new contracts can introduce new keys (e.g. "alb", later "ec2",
// "repo") without reshaping every caller. Well-known keys today: "domain",
// "alb".
type Target map[string]string

// Domain is the primary subject shared by today's contracts (the ACM cert's
// domain).
func (t Target) Domain() string { return t["domain"] }

// Get returns an arbitrary target parameter.
func (t Target) Get(k string) string { return t[k] }

// Has reports whether a non-empty value is present for k.
func (t Target) Has(k string) bool {
	v, ok := t[k]
	return ok && v != ""
}

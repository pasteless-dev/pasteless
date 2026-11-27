package policy

import "encoding/json"

// jsonNoValidate writes a policy as JSON with no validation. Only tests use it.
func jsonNoValidate(p *Policy) ([]byte, error) { return json.Marshal(p) }

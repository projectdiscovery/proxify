package swaggergen

// Operation represents an operation in the spec
type Method struct {
	Summary    string            `json:"summary,omitempty" yaml:"summary,omitempty"`
	Responses  map[int]*Response `json:"responses,omitempty" yaml:"responses,omitempty"`
	Parameters []*Parameter      `json:"parameters,omitempty" yaml:"parameters,omitempty"`
}

// NewMethod creates a new method
func NewMethod(reqRes RequestResponse) *Method {
	method := &Method{
		Responses:  map[int]*Response{},
		Parameters: NewParameters(reqRes.Request),
	}
	if reqRes.Response != nil {
		method.Responses = map[int]*Response{
			reqRes.Response.StatusCode: NewResponse(reqRes.Response),
		}
	}
	return method
}

// UpdateMethod updates a method
func (m *Method) UpdateMethod(reqRes RequestResponse) {
	if reqRes.Response != nil {
		if m.Responses == nil {
			// a spec read from a file leaves out the empty map
			m.Responses = map[int]*Response{}
		}
		if _, ok := m.Responses[reqRes.Response.StatusCode]; !ok {
			m.Responses[reqRes.Response.StatusCode] = NewResponse(reqRes.Response)
		} else {
			m.Responses[reqRes.Response.StatusCode].UpdateResponse(reqRes.Response)
		}
	}
	m.updateParameters(NewParameters(reqRes.Request))
}

// updateParameters merges the parameters of another request into the method.
// Only a parameter that every request had so far stays required.
func (m *Method) updateParameters(params []*Parameter) {
	for _, param := range params {
		known := findParameter(m.Parameters, param)
		param.Required = known != nil && known.Required
		if known != nil {
			mergeProperties(param.Schema, known.Schema)
		}
	}
	for _, known := range m.Parameters {
		if findParameter(params, known) == nil {
			known.Required = false
			params = append(params, known)
		}
	}
	m.Parameters = params
}

// mergeProperties adds the object properties of an earlier schema that the
// newer schema of the same parameter lacks.
func mergeProperties(schema, earlier *Schema) {
	if schema == nil || earlier == nil || schema.Type != "object" || earlier.Type != "object" {
		return
	}
	for key, value := range earlier.Properties {
		if _, ok := schema.Properties[key]; !ok {
			schema.Properties[key] = value
		}
	}
}

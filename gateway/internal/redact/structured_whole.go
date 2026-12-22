package redact

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"io"
	"regexp"
	"strings"
)

// Whole-document detection for narrative-only Tier 2 NER routing.
//
// ApplyNERBatch routes ONLY narrative fields to Tier 2 NER when the ENTIRE trimmed
// segment is a wholly parsed HL7v2 message or a complete, valid FHIR R4 JSON/XML
// document. Any surrounding prose (e.g. prose + "<Patient" or prose +
// {"resourceType":"x"}) sends the FULL segment to Tier 2 NER, so an appended
// structured marker can never bypass Tier 2 NER or the ner_required fail-closed path.
// Tier 1 structured extractors remain active in every case.

var (
	reHL7SegmentID = regexp.MustCompile("^[A-Z][A-Z0-9]{2}\\|")
	reXMLRootOpen  = regexp.MustCompile("^<([A-Za-z][A-Za-z0-9]*)(?:\\s[^>]*)?>")
)

// fhirR4ResourceTypes is the closed set of FHIR R4 (4.0.1) resource type names.
var fhirR4ResourceTypes = map[string]bool{}

func init() {
	for _, n := range strings.Fields(fhirR4ResourceTypeList) {
		fhirR4ResourceTypes[n] = true
	}
}

const fhirR4ResourceTypeList = "Account ActivityDefinition AdverseEvent AllergyIntolerance Appointment AppointmentResponse " +
	"AuditEvent Basic Binary BiologicallyDerivedProduct BodyStructure Bundle CapabilityStatement " +
	"CarePlan CareTeam CatalogEntry ChargeItem ChargeItemDefinition Claim ClaimResponse " +
	"ClinicalImpression CodeSystem Communication CommunicationRequest CompartmentDefinition " +
	"Composition ConceptMap Condition Consent Contract Coverage CoverageEligibilityRequest " +
	"CoverageEligibilityResponse DetectedIssue Device DeviceDefinition DeviceMetric DeviceRequest " +
	"DeviceUseStatement DiagnosticReport DocumentManifest DocumentReference EffectEvidenceSynthesis " +
	"Encounter Endpoint EnrollmentRequest EnrollmentResponse EpisodeOfCare EventDefinition " +
	"Evidence EvidenceVariable ExampleScenario ExplanationOfBenefit FamilyMemberHistory Flag Goal " +
	"GraphDefinition Group GuidanceResponse HealthcareService ImagingStudy Immunization " +
	"ImmunizationEvaluation ImmunizationRecommendation ImplementationGuide InsurancePlan Invoice " +
	"Library Linkage List Location Measure MeasureReport Media Medication MedicationAdministration " +
	"MedicationDispense MedicationKnowledge MedicationRequest MedicationStatement MedicinalProduct " +
	"MedicinalProductAuthorization MedicinalProductContraindication MedicinalProductIndication " +
	"MedicinalProductIngredient MedicinalProductInteraction MedicinalProductManufactured " +
	"MedicinalProductPackaged MedicinalProductPharmaceutical MedicinalProductUndesirableEffect " +
	"MessageDefinition MessageHeader MolecularSequence NamingSystem NutritionOrder Observation " +
	"ObservationDefinition OperationDefinition OperationOutcome Organization OrganizationAffiliation " +
	"Parameters Patient PaymentNotice PaymentReconciliation Person PlanDefinition Practitioner " +
	"PractitionerRole Procedure Provenance Questionnaire QuestionnaireResponse RelatedPerson " +
	"RequestGroup ResearchDefinition ResearchElementDefinition ResearchStudy ResearchSubject " +
	"RiskAssessment RiskEvidenceSynthesis Schedule SearchParameter ServiceRequest Slot Specimen " +
	"SpecimenDefinition StructureDefinition StructureMap Subscription Substance " +
	"SubstanceNucleicAcid SubstancePolymer SubstanceProtein SubstanceReferenceInformation " +
	"SubstanceSourceMaterial SupplyDelivery SupplyRequest Task TerminologyCapabilities TestReport " +
	"TestScript ValueSet VerificationResult VisionPrescription"

// IsWholeHL7v2 reports whether the entire trimmed text is an HL7v2 message: the first
// non-empty line starts with "MSH|" and every non-empty line is a valid HL7v2 segment.
func IsWholeHL7v2(text string) bool {
	t := strings.TrimSpace(text)
	if t == "" {
		return false
	}
	first := true
	for _, line := range strings.FieldsFunc(t, func(r rune) bool { return r == '\n' || r == '\r' }) {
		line = strings.TrimRight(line, " \t")
		if strings.TrimSpace(line) == "" {
			continue
		}
		if first {
			if !strings.HasPrefix(line, "MSH|") || len(line) < 8 {
				return false
			}
			first = false
			continue
		}
		if !reHL7SegmentID.MatchString(line) {
			return false
		}
	}
	return !first
}

// IsWholeFHIRJSON reports whether the entire trimmed text is one complete JSON object
// whose top-level "resourceType" is a known FHIR R4 resource.
func IsWholeFHIRJSON(text string) bool {
	t := strings.TrimSpace(text)
	if len(t) < 2 || t[0] != '{' {
		return false
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal([]byte(t), &obj); err != nil {
		return false
	}
	raw, ok := obj["resourceType"]
	if !ok {
		return false
	}
	var rt string
	if err := json.Unmarshal(raw, &rt); err != nil {
		return false
	}
	return fhirR4ResourceTypes[rt]
}

// IsWholeFHIRXML reports whether the entire trimmed text is one complete FHIR R4 XML
// document: optional <?xml ...?> declaration, a root element named after a known FHIR R4
// resource, well-formed XML, and a matching closing </ResourceType> with zero trailing prose.
func IsWholeFHIRXML(text string) bool {
	t := strings.TrimSpace(text)
	if !strings.HasPrefix(t, "<") {
		return false
	}
	body := t
	if strings.HasPrefix(body, "<?xml") {
		end := strings.Index(body, "?>")
		if end < 0 {
			return false
		}
		body = strings.TrimSpace(body[end+2:])
	}
	m := reXMLRootOpen.FindStringSubmatch(body)
	if m == nil || !fhirR4ResourceTypes[m[1]] {
		return false
	}
	root := m[1]
	if !strings.HasSuffix(body, "</"+root+">") {
		return false
	}
	dec := xml.NewDecoder(bytes.NewReader([]byte(body)))
	depth, roots := 0, 0
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return false
		}
		switch tk := tok.(type) {
		case xml.StartElement:
			if depth == 0 {
				roots++
				if tk.Name.Local != root {
					return false
				}
			}
			depth++
		case xml.EndElement:
			depth--
		case xml.CharData:
			if depth == 0 && strings.TrimSpace(string(tk)) != "" {
				return false
			}
		}
	}
	return roots == 1 && depth == 0
}

// wholeStructuredKind returns "hl7", "fhir", or "" when narrative-only NER routing must not apply.
func wholeStructuredKind(text string) string {
	if IsWholeHL7v2(text) {
		return "hl7"
	}
	if IsWholeFHIRJSON(text) || IsWholeFHIRXML(text) {
		return "fhir"
	}
	return ""
}

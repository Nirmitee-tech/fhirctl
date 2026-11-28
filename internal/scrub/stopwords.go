package scrub

import "strings"

// stopWords are names that are also everyday English or clinical words. A
// patient's given name, family name or city on this list is NOT removed when
// it stands alone, because removing it would also remove the ordinary word
// from every note for that patient ("no hope of recovery", "will follow up",
// "brown sputum", "Graves disease"). The name is still removed inside a full
// name ("Hope Okonkwo", "Okonkwo, Hope") and after a title ("Mrs. Brown").
//
// This is a trade-off, and it leaks: a note that says only "Hope was seen
// today" keeps the word Hope. Callers who cannot accept that should drop free
// text for these patients instead of scrubbing it.
var stopWords = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(`
		hope will may june april august grace faith joy rose mark bill frank
		gene art pat sue ray dean wade bob hunter major young brown white black
		green gray grey long short page ball bell bliss love king rich
		bishop moody hardy sharp strong mobile normal reading bath marathon
		chase lane price gentry cash case care able best last lord christian
		penny sunny summer winter autumn dawn eve ivy iris lily daisy violet
		amber ruby pearl crystal hazel olive sage storm sky river forest
		baker cook miller walker fisher carter mason porter turner
		addison graves crohn cushing parkinson wilson hodgkin down paget
		marfan raynaud bright still sterling wells hall hill moss
		mass cough pain fever rash stroke heart lung liver kidney blood
		pressure sugar acute chronic stable pt patient doctor nurse note
		left right lower upper back side head neck chest the and for with
		was has had not but are you all any can her his him she they them
		one two six ten new old due per day week month year date time
		home well good fine free general`) {
		m[w] = true
	}
	return m
}()

// IsStopWord reports whether a single word is kept when it appears alone.
func IsStopWord(w string) bool {
	return stopWords[strings.ToLower(strings.TrimSpace(w))]
}

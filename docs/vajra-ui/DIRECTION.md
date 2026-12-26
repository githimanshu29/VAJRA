# The Redaction Press

A person has one small problem. They want to move a visit to Friday. Who actually needs their number? Let the visitor answer by changing the request. The product's most distinctive material is language, including the many ways people in India write the same number.

The object is a small print machine. Its paper is a legible record of a decision. The registration marks, ink, moving paper and stamped-out text belong to the same physical process. Keep the rest of the page quiet enough to notice one altered character. Avoid padlocks as hero art, glowing network maps, loading theatre, shields, piles of badges, decorative dashboards, and a long introduction before the demo.

## Palette

| Use           | Color     | Pairing                                                           |
| ------------- | --------- | ----------------------------------------------------------------- |
| Warm paper    | `#F6F6EE` | Continuous page behind the story                                  |
| Pine ink      | `#102F26` | Headlines, redactions, primary controls, operator navigation      |
| Fern          | `#15563F` | Positive state text on paper                                      |
| Citron        | `#D4F681` | Pinpoint the editable digits and active navigation with pine text |
| Secondary ink | `#53645C` | Descriptions, trial conditions, captions                          |
| Rules         | `#C9D1C5` | Decorative separators only                                        |
| Amber         | `#834808` | Review required, with visible wording                             |
| Cranberry     | `#9B263C` | Blocking, rejected actions, errors                                |

Keep accents scarce. Citron means “look here”, never universal safety. Redaction uses a constant-width opaque mark per token. Render the masked string in the DOM. Covering raw characters with a visual overlay would expose them to selection and assistive software.

## Composition

- Load local Newsreader for conversational headings, Manrope for controls and prose, Anek Devanagari for Indic glyphs. Keep numbers legible. Verify vowel marks above and below the line. Use monospace for literal IDs and rules.
- Desktop uses a continuous paper field with a 46% reading column and 49% machine column. Align the draft with its result. Use the weight of the press and the headline to balance the page. A single action advances the experiment. The sample selector is secondary.
- Tablet moves the input and result onto the same row beneath the introduction and press. Switch navigation to a menu as space runs out.
- At 720px and below, follow the reading order of question, editable message, machine, decision and next action. Size the machine against the shorter viewport dimension. Let long messages and enlarged text push content down naturally.
- Console pages use a dark navigation rail with a single highlighted route, a compact environment line and task-specific forms. Preserve focus, visible field labels, readable status and explicit confirmation for consequential actions.

## Motion and fallback

`components/story/machine.ts` is a local Three.js scene with rounded geometry, a custom paper mesh, procedural texture, orthographic camera and lights. One button press feeds a sheet in about half a second. The paper follows a curve while type keeps its proportions. Stop rendering at rest. Dispose resources on unmount and keep resizing tied to the host.

Only pass the decision enum and synthetic example index to the renderer. Keep authored text, the reason and all interaction in HTML. Load the scene asynchronously. Reduced motion shows the final state immediately. If WebGL is unavailable, the neutral render in `apps/web/public/press.webp` remains visible. Never put the last decision on a reusable fallback image.

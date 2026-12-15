"""A labelled set for evaluating WebAtlas's document retrieval (the R in RAG).

Why this exists: the 301 unit tests check that the pipeline *runs*; they do not measure whether a
question actually retrieves the right document. This golden set does. It is a small, realistic
corpus of college documents (the kind WebAtlas is built to crawl) and twenty natural-language
questions, each labelled with the one document that answers it. The harness
(`scripts/eval_retrieval.py`) indexes the corpus with the real offline embedder and reports how
often the correct document is in the top-k retrieved passages.

The questions are deliberately paraphrased rather than copied from the documents, so the eval
measures retrieval, not string matching. Keep that property when adding cases.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Doc:
    key: str          # stable identifier, used as the retrieval label
    title: str
    doc_type: str
    text: str


@dataclass(frozen=True)
class Case:
    question: str
    expect: str       # the key of the document that should be retrieved


# --------------------------------------------------------------------------- corpus

CORPUS: list[Doc] = [
    Doc("fees", "Fee structure 2026-27", "xlsx",
        "Fee structure for the academic year 2026-27. Annual tuition: B.Tech Computer Science "
        "185000 rupees, B.Sc Physics 92000 rupees, MBA 240000 rupees. Hostel accommodation and "
        "mess charges are billed separately each semester."),
    Doc("scholarships", "Scholarship guidelines", "pdf",
        "Merit-cum-means scholarship guidelines. Eligibility is based on family income and academic "
        "merit. Selected students receive a waiver of up to fifty percent of tuition for the year."),
    Doc("international", "Guide for international applicants", "pdf",
        "Guide for international applicants. The office issues visa support letters, lists the "
        "English language requirements such as IELTS and TOEFL, and quotes all fees in US dollars."),
    Doc("prospectus", "Prospectus 2026", "pdf",
        "Undergraduate and postgraduate prospectus 2026. Programmes on offer, campus life, hostel "
        "and residence facilities, and the full admissions calendar with key dates."),
    Doc("exam_timetable", "Examination timetable December 2026", "pdf",
        "End-semester examination timetable for December 2026. Dates, reporting times and seating "
        "arrangements for every programme and year of study."),
    Doc("anti_ragging", "Anti-ragging circular", "pdf",
        "Anti-ragging circular. Details of the anti-ragging committee, the student helpline number "
        "to call if you are harassed by seniors, and the disciplinary action taken against offenders."),
    Doc("holidays", "Holiday list 2027", "pdf",
        "List of public and institutional holidays for the calendar year 2027, with the days the "
        "campus and offices remain closed."),
    Doc("tender_lab", "Tender: physics laboratory equipment", "pdf",
        "Tender notice for the supply and installation of physics laboratory equipment. The notice "
        "gives the last date for submission of bids and the earnest money deposit required."),
    Doc("tender_boq", "Bill of quantities", "xlsx",
        "Bill of quantities for laboratory procurement: twelve oscilloscopes, eight function "
        "generators and twenty digital multimeters, with make and model for each line item."),
    Doc("award_letter", "Letter of award: campus Wi-Fi", "pdf",
        "Letter of award for the campus Wi-Fi upgrade contract, September 2025, naming the "
        "successful bidder and the awarded contract value."),
    Doc("research_annual", "Research annual report 2025", "pdf",
        "Research annual report 2025. The institute recorded 142 publications, 18 externally funded "
        "projects and four patents filed across its departments during the year."),
    Doc("grant_proposal", "Grant proposal (draft)", "docx",
        "Confidential draft grant proposal for a low-cost seismic sensor network for early "
        "earthquake detection and warning in remote districts. Working draft, not for circulation."),
    Doc("publications", "Publications 2025", "xlsx",
        "List of 2025 publications with authors and venues, including a paper on seismic sensor "
        "arrays and several on machine learning for signal processing."),
    Doc("cs_syllabus", "B.Tech Computer Science syllabus", "pdf",
        "B.Tech Computer Science syllabus. Core courses cover data structures, operating systems, "
        "computer networks, database systems and machine learning, plus electives and labs."),
    Doc("networks_lab", "Computer networks lab manual", "pdf",
        "Computer networks laboratory manual. Experiments on socket programming and packet capture; "
        "students upload their results to the lab server at the end of each session."),
    Doc("physics_syllabus", "B.Sc Physics syllabus", "pdf",
        "B.Sc Physics syllabus. The programme covers classical mechanics, electromagnetism, "
        "thermodynamics and quantum mechanics, with practical laboratory work each semester."),
    Doc("history_reading", "History reading list, semester 3", "docx",
        "History department reading list for semester three: primary sources and secondary "
        "literature on modern political and social history."),
    Doc("business_cases", "Operations management case pack", "pdf",
        "Operations management case study pack for MBA students, covering supply chain design, "
        "inventory control and process improvement with worked examples."),
    Doc("library_eresources", "Library e-resources guide", "pdf",
        "Guide to the library's electronic resources. How to reach the journal databases and "
        "e-books from off campus through the library proxy and the campus VPN."),
    Doc("accreditation", "Accreditation self-study report 2025", "pdf",
        "Self-study report prepared for accreditation in 2025, addressing the seven assessment "
        "criteria in turn with supporting evidence and data."),
    Doc("org_chart", "Organisation chart", "pdf",
        "Institutional organisation chart showing the governing body, the academic council and the "
        "administrative departments, with reporting lines between them."),
    Doc("alumni_reunion", "Alumni reunion 2026 brochure", "pdf",
        "Alumni reunion 2026 brochure. Schedule of events, guided campus tours, the gala dinner and "
        "how to register to attend."),
]

# --------------------------------------------------------------------------- questions

CASES: list[Case] = [
    Case("How much is the yearly tuition for the computer science B.Tech?", "fees"),
    Case("What financial help can students from low-income families get?", "scholarships"),
    Case("Do you give visa support letters to students coming from abroad?", "international"),
    Case("What facilities and key dates are in the admissions brochure?", "prospectus"),
    Case("When are the end-of-semester exams being held this December?", "exam_timetable"),
    Case("Who do I contact if seniors are harassing me?", "anti_ragging"),
    Case("Which days will the campus be closed next year?", "holidays"),
    Case("What is the deadline to submit a bid for the physics lab equipment?", "tender_lab"),
    Case("How many oscilloscopes are being bought for the laboratories?", "tender_boq"),
    Case("Who won the campus wireless network upgrade contract?", "award_letter"),
    Case("How many research papers did the institute publish last year?", "research_annual"),
    Case("Tell me about the project on detecting earthquakes early.", "grant_proposal"),
    Case("Is there a paper about seismic sensor arrays?", "publications"),
    Case("What topics does the computer science degree cover?", "cs_syllabus"),
    Case("Where do students put the results from the networking lab experiments?", "networks_lab"),
    Case("Which subjects are taught in the physics degree?", "physics_syllabus"),
    Case("What should I read for third-semester history?", "history_reading"),
    Case("Is there a collection of operations management case studies?", "business_cases"),
    Case("How can I open the library's journals from home?", "library_eresources"),
    Case("What evidence was submitted for the accreditation review?", "accreditation"),
]
